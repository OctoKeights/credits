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

//! `milestone_pledges` through the ledger store.

use xcr_contracts::milestone_pledges::Tranche;
use xcr_contracts::wire::Codec;
use xcr_state::WalRecord;
use xcr_state::milestone_pledges::*;
use xcr_types::{Address, Amount, Hash32};

use crate::*;
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_types::{EpochId, PocketState};

const DEADLINE: u64 = 1_900_000_000;

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn addr(n: u8) -> Address {
    Address::from_bytes([n; 32])
}

fn temp_wal(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr_mp_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("ledger.wal")
}

fn pledge(status: u8) -> StoredMilestonePledge {
    StoredMilestonePledge {
        group_pledge_id: Hash32::from_bytes([0x77; 32]),
        creator: addr(1),
        beneficiary: addr(2),
        title: "Bridge repair".to_owned(),
        goal_amount: xcr(30),
        deadline_unix: DEADLINE,
        status,
        tranches: vec![
            Tranche {
                share_bps: 2_500,
                unlock_unix: 0,
            },
            Tranche {
                share_bps: 3_500,
                unlock_unix: DEADLINE + 100,
            },
            Tranche {
                share_bps: 4_000,
                unlock_unix: DEADLINE + 200,
            },
        ],
        released_tranches: 0,
        pledges: vec![(addr(3), xcr(10)), (addr(4), xcr(30))],
        vetoes: Vec::new(),
        owed: Vec::new(),
        closed_unix: 0,
    }
}

fn record(n: u8, pledge: StoredMilestonePledge) -> WalRecord {
    WalRecord::UpsertMilestonePledge {
        tx_id: Hash32::from_bytes([n; 32]),
        pledge,
        pocket_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    }
}

#[test]
fn record_round_trips_under_tag_53() {
    let mut p = pledge(MILESTONE_VETOED);
    p.released_tranches = 1;
    p.vetoes = vec![addr(4)];
    p.owed = vec![(addr(3), xcr(7))];
    p.closed_unix = DEADLINE + 50;
    let rec = WalRecord::UpsertMilestonePledge {
        tx_id: Hash32::from_bytes([1; 32]),
        pledge: p,
        pocket_updates: vec![(addr(4), xcr(22))],
        fee_burned: Amount::from_bits(3),
    };
    let mut out = Vec::new();
    let tag = rec.encode_payload_into(&mut out);
    assert_eq!(tag, 53);
    assert_eq!(out.len(), rec.payload_size_hint());
    assert_eq!(WalRecord::decode(tag, &out), Some(rec));
    assert!(crate::wal_codec::is_known_wal_tag(53));
}

#[test]
fn a_record_that_released_more_tranches_than_it_has_is_refused() {
    let mut p = pledge(MILESTONE_FUNDED);
    p.released_tranches = 4;
    let mut bytes = Vec::new();
    MilestonePledge.put(&p, &mut bytes);
    assert_eq!(MilestonePledge.take(&bytes, &mut 0), None);
    p.released_tranches = 3;
    let mut bytes = Vec::new();
    MilestonePledge.put(&p, &mut bytes);
    assert_eq!(MilestonePledge.take(&bytes, &mut 0), Some(p));
}

#[test]
fn held_money_follows_the_state() {
    let open = pledge(MILESTONE_OPEN);
    assert_eq!(open.held_bits(), u128::from(xcr(40).bits()));
    let mut funded = pledge(MILESTONE_FUNDED);
    assert_eq!(funded.held_bits(), u128::from(xcr(40).bits()));
    funded.released_tranches = 1;
    assert_eq!(funded.released_amount(), xcr(10));
    assert_eq!(funded.held_bits(), u128::from(xcr(30).bits()));
    funded.released_tranches = 3;
    assert_eq!(funded.held_bits(), 0);
    let mut vetoed = pledge(MILESTONE_VETOED);
    vetoed.released_tranches = 1;
    assert_eq!(vetoed.held_bits(), 0);
    assert!(!vetoed.is_live());
    vetoed.owed = vec![(addr(3), xcr(7))];
    assert_eq!(vetoed.held_bits(), u128::from(xcr(7).bits()));
    assert!(vetoed.is_live());
    assert_eq!(pledge(MILESTONE_COMPLETED).held_bits(), 0);
    assert!(!pledge(MILESTONE_COMPLETED).is_live());
    assert!(!pledge(MILESTONE_REFUNDED).is_live());
}

/// Every stored field is in the leaf.
#[test]
fn leaf_covers_every_field() {
    let base = pledge(MILESTONE_FUNDED);
    let mut variants = vec![base.clone(); 13];
    variants[1].group_pledge_id = Hash32::from_bytes([0x78; 32]);
    variants[2].creator = addr(9);
    variants[3].beneficiary = addr(9);
    variants[4].title.push('!');
    variants[5].goal_amount = xcr(31);
    variants[6].deadline_unix += 1;
    variants[7].status = MILESTONE_OPEN;
    variants[8].tranches[2].unlock_unix += 1;
    variants[9].released_tranches = 1;
    variants[10].pledges[0].1 = xcr(11);
    variants[11].vetoes = vec![addr(3)];
    variants[12].owed = vec![(addr(3), xcr(1))];
    let mut closed = base.clone();
    closed.closed_unix = 5;
    variants.push(closed);
    let distinct: std::collections::BTreeSet<_> = variants.iter().map(leaf_hash).collect();
    assert_eq!(distinct.len(), variants.len());
}

/// A pledge's money is in the supply check and its leaf in the state root; both are the
/// same after a restart (WAL replay), after compaction, and on a ledger rebuilt from the
/// snapshot records catch-up sync sends. A pledge that has ended and owes nothing holds
/// nothing, has no leaf, and is cleared away a month later without moving the root.
#[test]
fn pledge_survives_restart_compaction_and_sync_and_ends_clean() {
    let path = temp_wal("restart");
    let mut ledger = PersistentLedger::open(&path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: xcr(100),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [1; 32]);
    let backer = kp.address();
    ledger
        .append(WalRecord::UpsertPocket {
            address: backer,
            public_key: kp.public_key(),
            state: PocketState::new(xcr(100), xcr(500)),
        })
        .unwrap();
    let empty_root = ledger.state_merkle_root();
    let accounted = ledger.total_live_accounted_bits();

    // The backer pledges 40: the money leaves the Pocket and is held by the pledge.
    let mut p = pledge(MILESTONE_FUNDED);
    p.pledges = vec![(backer, xcr(40))];
    let tx_id = Hash32::from_bytes([0x53; 32]);
    ledger
        .append(WalRecord::UpsertMilestonePledge {
            tx_id,
            pledge: p.clone(),
            pocket_updates: vec![(backer, xcr(60))],
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    assert_eq!(ledger.total_live_accounted_bits(), accounted);
    assert_eq!(ledger.supply_check_report().locked_contracts_total, xcr(40));
    assert!(ledger.spent_nullifiers.contains(&tx_id));
    let root = ledger.state_merkle_root();
    assert_ne!(root, empty_root);

    // What catch-up sync sends rebuilds the same pledge.
    let snapshot = ledger.contract_snapshot_records(Some(tx_id));
    assert!(snapshot.iter().any(
        |r| matches!(r, WalRecord::UpsertMilestonePledge { pledge, pocket_updates, .. }
            if *pledge == p && pocket_updates.is_empty())
    ));
    drop(ledger);

    let mut ledger = PersistentLedger::open(&path).unwrap();
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.milestone_pledges[&p.group_pledge_id], p);
    ledger.compact_checkpoint().unwrap();
    assert_eq!(ledger.state_merkle_root(), root);
    drop(ledger);
    let mut ledger = PersistentLedger::open(&path).unwrap();
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.milestone_pledges[&p.group_pledge_id], p);
    assert_eq!(ledger.total_live_accounted_bits(), accounted);

    // A veto refund the backer cannot take yet: all 40 stay held as owed.
    let mut vetoed = p.clone();
    vetoed.status = MILESTONE_VETOED;
    vetoed.vetoes = vec![backer];
    vetoed.owed = vec![(backer, xcr(40))];
    vetoed.closed_unix = DEADLINE + 10;
    ledger.append(record(2, vetoed.clone())).unwrap();
    assert_eq!(ledger.supply_check_report().locked_contracts_total, xcr(40));
    assert_eq!(ledger.total_live_accounted_bits(), accounted);
    // A live pledge is never cleared away, however old.
    assert_eq!(ledger.prune_closed_contracts(u64::MAX, 3_600), 0);
    let owed_root = ledger.state_merkle_root();
    drop(ledger);
    let mut ledger = PersistentLedger::open(&path).unwrap();
    assert_eq!(ledger.state_merkle_root(), owed_root);

    // Paid: the pledge holds nothing and its leaf is gone.
    let mut paid = vetoed.clone();
    paid.owed.clear();
    ledger
        .append(WalRecord::UpsertMilestonePledge {
            tx_id: Hash32::from_bytes([3; 32]),
            pledge: paid,
            pocket_updates: vec![(backer, xcr(100))],
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    assert_eq!(
        ledger.supply_check_report().locked_contracts_total,
        Amount::ZERO
    );
    assert_eq!(ledger.total_live_accounted_bits(), accounted);
    let ended_root = ledger.state_merkle_root();
    assert_ne!(ended_root, owed_root);

    // It stays a month for wallets to read, then goes, and the root does not move.
    let month = 30 * 86_400;
    assert_eq!(
        ledger.prune_closed_contracts(DEADLINE + 10 + month - 1, 3_600),
        0
    );
    assert_eq!(ledger.milestone_pledges.len(), 1);
    assert_eq!(
        ledger.prune_closed_contracts(DEADLINE + 10 + month, 3_600),
        1
    );
    assert!(ledger.milestone_pledges.is_empty());
    assert_eq!(ledger.state_merkle_root(), ended_root);
    ledger.compact_checkpoint().unwrap();
    drop(ledger);
    let ledger = PersistentLedger::open(&path).unwrap();
    assert_eq!(ledger.state_merkle_root(), ended_root);
    assert!(ledger.milestone_pledges.is_empty());
    // The pledge's id stays spent, so its creation cannot be replayed.
    assert!(ledger.spent_nullifiers.contains(&tx_id));
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
