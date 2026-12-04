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

//! `cancellable_sends` through the ledger store.

use xcr_state::WalRecord;
use xcr_types::{Address, Amount, Hash32};

use crate::*;
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_types::{EpochId, PocketState};

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn temp_wal(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr_cs_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("ledger.wal")
}

fn funded_ledger(path: &std::path::Path) -> (PersistentLedger, Address, Address) {
    let mut ledger = PersistentLedger::open(path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: xcr(300),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    let mut addrs = Vec::new();
    for (seed, credits) in [([1u8; 32], 200u64), ([2u8; 32], 100)] {
        let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, seed);
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(xcr(credits), xcr(500)),
            })
            .unwrap();
        addrs.push(kp.address());
    }
    (ledger, addrs[0], addrs[1])
}

fn send(sender: Address, recipient: Address, status: u8) -> StoredCancellableSend {
    StoredCancellableSend {
        send_id: Hash32::from_bytes([0x5e; 32]),
        sender,
        recipient,
        amount: xcr(40),
        cancel_until_unix: 1_900_000_000,
        status,
        copilot_at_creation: None,
    }
}

#[test]
fn record_round_trips_and_rejects_unknown_status() {
    let rec = WalRecord::UpsertCancellableSend {
        tx_id: Hash32::from_bytes([1; 32]),
        send: send(
            Address::from_bytes([2; 32]),
            Address::from_bytes([3; 32]),
            2,
        ),
        pocket_updates: vec![(Address::from_bytes([2; 32]), xcr(7))],
        fee_burned: Amount::from_bits(3),
    };
    let mut out = Vec::new();
    let tag = rec.encode_payload_into(&mut out);
    assert_eq!(tag, 44);
    assert_eq!(out.len(), rec.payload_size_hint());
    assert_eq!(WalRecord::decode(tag, &out), Some(rec));
    out[144] = 3;
    assert_eq!(WalRecord::decode(tag, &out), None);
    assert!(super::super::is_known_wal_tag(44));
}

/// A pending send keeps its money counted and its leaf in the state root; settling moves it
/// to the recipient. Reopening (WAL replay) and compaction give the same root and totals.
#[test]
fn pending_send_survives_restart_and_compaction_then_settles() {
    let path = temp_wal("restart");
    let (mut ledger, alice, bob) = funded_ledger(&path);
    let before = ledger.total_live_accounted_bits();
    let fee = Amount::from_bits(10);

    let pending = send(alice, bob, CANCELLABLE_PENDING);
    ledger
        .append(WalRecord::UpsertCancellableSend {
            tx_id: pending.send_id,
            send: pending.clone(),
            pocket_updates: vec![(alice, xcr(160).checked_sub(fee).unwrap())],
            fee_burned: fee,
        })
        .unwrap();
    assert_eq!(
        ledger.total_live_accounted_bits(),
        before - fee.bits() as u128
    );
    let root = ledger.state_merkle_root();
    assert_eq!(ledger.pending_cancellable_sends_for(&bob).len(), 1);
    assert_eq!(ledger.pending_cancellable_sends_for(&alice).len(), 1);
    assert!(ledger.cancellable_sends_due(1_900_000_001, 300).is_empty());
    assert_eq!(
        ledger.cancellable_sends_due(1_900_000_300, 300),
        vec![pending.send_id]
    );
    drop(ledger);

    let mut ledger = PersistentLedger::open(&path).unwrap();
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.cancellable_sends[&pending.send_id], pending);
    ledger.compact_checkpoint().unwrap();
    drop(ledger);
    let mut ledger = PersistentLedger::open(&path).unwrap();
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(
        ledger.total_live_accounted_bits(),
        before - fee.bits() as u128
    );
    assert!(ledger.cancellable_sends[&pending.send_id].is_pending());

    let settled = StoredCancellableSend {
        status: CANCELLABLE_SETTLED,
        ..pending.clone()
    };
    let bob_bal = ledger.pockets[&bob].state.balance;
    ledger
        .append(WalRecord::UpsertCancellableSend {
            tx_id: Hash32::from_bytes([0x77; 32]),
            send: settled,
            pocket_updates: vec![(bob, bob_bal.checked_add(xcr(40)).unwrap())],
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    assert_eq!(ledger.pockets[&bob].state.balance, xcr(140));
    assert_eq!(
        ledger.total_live_accounted_bits(),
        before - fee.bits() as u128
    );
    assert!(ledger.pending_cancellable_sends_for(&bob).is_empty());
    let settled_root = ledger.state_merkle_root();
    assert_ne!(settled_root, root);
    drop(ledger);

    let mut ledger = PersistentLedger::open(&path).unwrap();
    assert_eq!(ledger.state_merkle_root(), settled_root);
    assert_eq!(ledger.prune_closed_contracts(0, 0), 1);
    assert!(ledger.cancellable_sends.is_empty());
    assert_eq!(ledger.state_merkle_root(), settled_root);
}
