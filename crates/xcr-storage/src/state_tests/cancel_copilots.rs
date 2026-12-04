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

//! `cancel_copilots` through the ledger store.

use xcr_contracts::cancel_copilot::{CopilotChange, CopilotRecord};
use xcr_crypto::PublicKey;
use xcr_state::WalRecord;
use xcr_state::cancel_copilots::*;
use xcr_types::{Address, Amount, Hash32};

use crate::*;
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_types::{EpochId, PocketState};

fn key(seed: u8) -> PublicKey {
    Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [seed; 32]).public_key()
}

fn temp_wal(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr_copilot_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("ledger.wal")
}

#[test]
fn stored_form_and_record_convert_both_ways() {
    let owner = Address::from_bytes([7; 32]);
    for record in [
        CopilotRecord::default(),
        CopilotRecord {
            current: Some(key(1)),
            pending: None,
            pending_effective_unix: 0,
        },
        CopilotRecord {
            current: Some(key(1)),
            pending: Some(CopilotChange::Remove),
            pending_effective_unix: 99,
        },
        CopilotRecord {
            current: None,
            pending: Some(CopilotChange::Set(key(2))),
            pending_effective_unix: 5,
        },
    ] {
        let stored = StoredCopilot::from_record(owner, &record);
        assert_eq!(stored.record(), record);
        assert_eq!(stored.is_empty(), record == CopilotRecord::default());
    }
}

#[test]
fn record_round_trips_under_tag_51() {
    let rec = WalRecord::UpsertCopilot {
        tx_id: Hash32::from_bytes([1; 32]),
        copilot: StoredCopilot {
            owner: Address::from_bytes([2; 32]),
            current: Some(key(3)),
            pending: Some((None, 1_900_000_000)),
        },
        pocket_updates: vec![(Address::from_bytes([2; 32]), Amount::from_bits(7))],
        fee_burned: Amount::from_bits(3),
    };
    let mut out = Vec::new();
    let tag = rec.encode_payload_into(&mut out);
    assert_eq!(tag, TAG_UPSERT_COPILOT);
    assert_eq!(out.len(), rec.payload_size_hint());
    assert_eq!(WalRecord::decode(tag, &out), Some(rec));
    assert!(crate::is_known_wal_tag(TAG_UPSERT_COPILOT));
}

/// Every part of a record is in its leaf, so two nodes that hold different records for an
/// owner hold different state roots.
#[test]
fn leaf_covers_every_field() {
    let base = StoredCopilot {
        owner: Address::from_bytes([2; 32]),
        current: Some(key(3)),
        pending: Some((Some(key(4)), 10)),
    };
    let variants = [
        StoredCopilot {
            owner: Address::from_bytes([9; 32]),
            ..base
        },
        StoredCopilot {
            current: Some(key(5)),
            ..base
        },
        StoredCopilot {
            current: None,
            ..base
        },
        StoredCopilot {
            pending: None,
            ..base
        },
        StoredCopilot {
            pending: Some((None, 10)),
            ..base
        },
        StoredCopilot {
            pending: Some((Some(key(4)), 11)),
            ..base
        },
        StoredCopilot {
            pending: Some((None, 0)),
            current: Some(key(3)),
            owner: base.owner,
        },
    ];
    let mut leaves = vec![copilot_leaf_hash(&base)];
    leaves.extend(variants.iter().map(copilot_leaf_hash));
    let distinct: std::collections::BTreeSet<_> = leaves.iter().collect();
    assert_eq!(distinct.len(), leaves.len());
}

/// A co-pilot record is in the state root, and the root and the record are the same after
/// a restart (WAL replay), after compaction, and on a ledger rebuilt from the snapshot
/// records catch-up sync sends. Clearing the record takes its leaf out again.
#[test]
fn record_survives_restart_compaction_and_sync_and_clears() {
    let path = temp_wal("restart");
    let mut ledger = PersistentLedger::open(&path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(100).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [1; 32]);
    let owner = kp.address();
    ledger
        .append(WalRecord::UpsertPocket {
            address: owner,
            public_key: kp.public_key(),
            state: PocketState::new(
                Amount::from_credits(100).unwrap(),
                Amount::from_credits(500).unwrap(),
            ),
        })
        .unwrap();
    let empty_root = ledger.state_merkle_root();
    let fee = Amount::from_bits(10);
    let copilot = StoredCopilot {
        owner,
        current: Some(key(3)),
        pending: Some((None, 1_900_000_000)),
    };
    let balance = Amount::from_credits(100).unwrap().checked_sub(fee).unwrap();
    let tx_id = Hash32::from_bytes([0x51; 32]);
    ledger
        .append(WalRecord::UpsertCopilot {
            tx_id,
            copilot,
            pocket_updates: vec![(owner, balance)],
            fee_burned: fee,
        })
        .unwrap();
    assert_eq!(ledger.pockets[&owner].state.balance, balance);
    assert!(ledger.spent_nullifiers.contains(&tx_id));
    assert_eq!(ledger.copilot_record(&owner), Some(copilot.record()));
    let root = ledger.state_merkle_root();
    assert_ne!(root, empty_root);

    // What catch-up sync sends rebuilds the same record.
    let snapshot = ledger.contract_snapshot_records(Some(tx_id));
    assert!(snapshot.iter().any(
        |r| matches!(r, WalRecord::UpsertCopilot { copilot: c, pocket_updates, .. }
            if *c == copilot && pocket_updates.is_empty())
    ));
    drop(ledger);

    let mut ledger = PersistentLedger::open(&path).unwrap();
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.copilot_record(&owner), Some(copilot.record()));
    ledger.compact_checkpoint().unwrap();
    drop(ledger);
    let mut ledger = PersistentLedger::open(&path).unwrap();
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.copilot_record(&owner), Some(copilot.record()));
    assert!(ledger.spent_nullifiers.contains(&tx_id));

    // An empty record removes the entry and its leaf.
    let cleared_root_before = ledger.state_merkle_root();
    ledger
        .append(WalRecord::UpsertCopilot {
            tx_id: Hash32::from_bytes([0x52; 32]),
            copilot: StoredCopilot {
                owner,
                current: None,
                pending: None,
            },
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    assert_eq!(ledger.copilot_record(&owner), None);
    assert_ne!(ledger.state_merkle_root(), cleared_root_before);
    let cleared = ledger.state_merkle_root();
    drop(ledger);
    let ledger = PersistentLedger::open(&path).unwrap();
    assert_eq!(ledger.state_merkle_root(), cleared);
    assert_eq!(ledger.copilot_record(&owner), None);
}
