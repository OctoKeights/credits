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

//! `offline_allowances` through the ledger store.

use xcr_crypto::PublicKey;
use xcr_state::WalRecord;
use xcr_state::offline_allowances::*;
use xcr_types::{Address, Amount, Hash32, PocketState};

use crate::*;
use xcr_crypto::SignatureScheme;

fn sample(closed: bool) -> StoredOfflineAllowance {
    let mut a = StoredOfflineAllowance {
        allowance_id: Hash32::from_bytes([1; 32]),
        owner: Address::from_bytes([2; 32]),
        owner_pubkey: PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::from_bytes([3; 32]),
        },
        amount: Amount::from_bits(1_000),
        pay_until_unix: 100,
        claims_until_unix: 200,
        paid_out: Amount::from_bits(300),
        double_spent: true,
        closed,
        claims: Vec::new(),
    };
    for b in [9u8, 4, 7] {
        assert!(a.insert_claim(StoredOfflineClaim {
            payment_id: Hash32::from_bytes([b; 32]),
            recipient: Address::from_bytes([b; 32]),
            counter: u32::from(b),
            slice_start: Amount::from_bits(0),
            amount: Amount::from_bits(100),
            status: CLAIM_PAID,
            paid: Amount::from_bits(100),
        }));
    }
    assert!(!a.insert_claim(a.claims[0].clone()));
    a
}

#[test]
fn record_round_trips_and_claims_stay_sorted() {
    let a = sample(false);
    assert!(
        a.claims
            .windows(2)
            .all(|w| w[0].payment_id < w[1].payment_id)
    );
    assert!(a.claim(&Hash32::from_bytes([7; 32])).is_some());
    assert_eq!(a.locked(), Amount::from_bits(700));
    let rec = WalRecord::UpsertOfflineAllowance {
        tx_id: Hash32::from_bytes([5; 32]),
        allowance: a.clone(),
        auto_onboard_pocket: Some((
            Address::from_bytes([6; 32]),
            a.owner_pubkey,
            PocketState::new(Amount::from_bits(100), Amount::from_bits(5)),
        )),
        pocket_updates: vec![(Address::from_bytes([8; 32]), Amount::from_bits(42))],
        fee_burned: Amount::from_bits(3),
    };
    let mut payload = Vec::new();
    let tag = rec.encode_payload_into(&mut payload);
    assert_eq!(tag, TAG_UPSERT_OFFLINE_ALLOWANCE);
    assert_eq!(payload.len(), rec.payload_size_hint());
    let mut tagged = vec![tag];
    tagged.extend_from_slice(&payload);
    assert_eq!(WalRecord::from_tagged_bytes(&tagged), Some(rec));
}

#[test]
fn compaction_and_replay_keep_open_allowances_and_the_root() {
    let dir = std::env::temp_dir().join(format!("xcr_offline_store_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("offline.wal");
    let mut l = PersistentLedger::open(&path).unwrap();
    let mut closed = sample(true);
    closed.allowance_id = Hash32::from_bytes([0xc1; 32]);
    for (i, a) in [sample(false), closed].into_iter().enumerate() {
        l.append(WalRecord::UpsertOfflineAllowance {
            tx_id: Hash32::from_bytes([0x50 + i as u8; 32]),
            allowance: a,
            auto_onboard_pocket: None,
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    }
    let root = l.state_merkle_root();
    assert_eq!(
        l.supply_check_report().locked_contracts_total,
        Amount::from_bits(700)
    );
    l.compact_checkpoint().unwrap();
    assert_eq!(l.state_merkle_root(), root);
    drop(l);
    let reopened = PersistentLedger::open(&path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root);
    assert_eq!(
        reopened.offline_allowances[&Hash32::from_bytes([1; 32])],
        sample(false)
    );
    assert_eq!(
        reopened.supply_check_report().locked_contracts_total,
        Amount::from_bits(700)
    );
    assert!(crate::is_known_wal_tag(TAG_UPSERT_OFFLINE_ALLOWANCE));
}

#[test]
fn closed_allowances_leave_the_state_root_and_the_locked_total() {
    assert!(sample(false).leaf_hash().is_some());
    let closed = sample(true);
    assert_eq!(closed.leaf_hash(), None);
    assert_eq!(closed.locked(), Amount::ZERO);
    // The leaf commits to the claims.
    let mut other = sample(false);
    other.claims[0].status = CLAIM_HELD;
    assert_ne!(other.leaf_hash(), sample(false).leaf_hash());
}

#[test]
fn partitioned_hemispheres_merge_offline_allowances_commutatively_with_zero_reorg() {
    let base = StoredOfflineAllowance {
        allowance_id: Hash32::from_bytes([0x77; 32]),
        owner: Address::from_bytes([0x01; 32]),
        owner_pubkey: sample(false).owner_pubkey,
        amount: Amount::from_bits(1_000),
        pay_until_unix: 2_000_000_000,
        claims_until_unix: 2_000_086_400,
        paid_out: Amount::ZERO,
        double_spent: false,
        closed: false,
        claims: Vec::new(),
    };

    let mut americas = base.clone();
    americas.insert_claim(StoredOfflineClaim {
        payment_id: Hash32::from_bytes([0x10; 32]),
        recipient: Address::from_bytes([0xa1; 32]),
        counter: 1,
        slice_start: Amount::ZERO,
        amount: Amount::from_bits(300),
        status: CLAIM_PAID,
        paid: Amount::from_bits(300),
    });
    americas.paid_out = Amount::from_bits(300);

    let mut eurasia = base;
    eurasia.insert_claim(StoredOfflineClaim {
        payment_id: Hash32::from_bytes([0x20; 32]),
        recipient: Address::from_bytes([0xb2; 32]),
        counter: 2,
        slice_start: Amount::from_bits(300),
        amount: Amount::from_bits(450),
        status: CLAIM_PAID,
        paid: Amount::from_bits(450),
    });
    eurasia.paid_out = Amount::from_bits(450);

    // Reconnecting after a multi-week cable cut produces bit-identical state roots in either order!
    let ab = merge_partitioned_allowances(&americas, &eurasia).unwrap();
    let ba = merge_partitioned_allowances(&eurasia, &americas).unwrap();
    assert_eq!(ab, ba);
    assert_eq!(ab.leaf_hash(), ba.leaf_hash());
    assert!(!ab.double_spent);
    assert_eq!(ab.paid_out, Amount::from_bits(750));
    assert_eq!(ab.claims.len(), 2);
}
