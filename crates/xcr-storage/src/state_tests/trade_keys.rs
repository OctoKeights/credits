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

//! `trade_keys` through the ledger store.

use xcr_contracts::restricted_keys::{KEY_ROLE_TRADE_ONLY, TradeKeyBand, TradeKeyUsage};
use xcr_state::WalRecord;
use xcr_types::{Address, Amount, Hash32};

use crate::*;
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_types::{EpochId, PocketState};

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn temp_wal(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr_tk_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("ledger.wal")
}

fn keypair(seed: u8) -> Keypair {
    Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [seed; 32])
}

fn funded_ledger(path: &std::path::Path) -> (PersistentLedger, Address) {
    let mut ledger = PersistentLedger::open(path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: xcr(200),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    let owner = keypair(1);
    ledger
        .append(WalRecord::UpsertPocket {
            address: owner.address(),
            public_key: owner.public_key(),
            state: PocketState::new(xcr(200), xcr(500)),
        })
        .unwrap();
    (ledger, owner.address())
}

fn key(owner: Address, units_used: u64) -> StoredTradeKey {
    StoredTradeKey {
        owner,
        proxy_pubkey: keypair(2).public_key(),
        band: TradeKeyBand {
            asset_id: Hash32::from_bytes([7; 32]),
            min_sell_price_bits: 900,
            max_buy_price_bits: 800,
            max_units_per_order: Some(10),
            max_units_per_day: 50,
            max_fee_bits_per_order: 2_000,
            max_fee_bits_per_day: 20_000,
        },
        usage: TradeKeyUsage {
            day: 19_000,
            units: units_used,
            fee_bits: 1_000 * units_used,
        },
        bind_id: Hash32::from_bytes([1; 32]),
    }
}

fn record(n: u8, key: StoredTradeKey) -> WalRecord {
    WalRecord::UpsertTradeKey {
        tx_id: Hash32::from_bytes([n; 32]),
        key,
        order_updates: Vec::new(),
        asset_updates: Vec::new(),
        pocket_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    }
}

#[test]
fn record_round_trips_under_tag_49() {
    let rec = record(1, key(Address::from_bytes([3; 32]), 4));
    let mut out = Vec::new();
    let tag = rec.encode_payload_into(&mut out);
    assert_eq!(tag, 49);
    assert_eq!(out.len(), rec.payload_size_hint());
    assert_eq!(WalRecord::decode(tag, &out), Some(rec));
    assert!(crate::wal_codec::is_known_wal_tag(49));
}

/// The band and the usage are in the state root, and reopening the log (replay) and
/// compaction give the same root.
#[test]
fn band_and_usage_are_in_the_state_root_and_survive_restart_and_compaction() {
    let path = temp_wal("restart");
    let (mut ledger, owner) = funded_ledger(&path);
    let delegate = keypair(2).address();
    let before = ledger.state_merkle_root();
    ledger.append(record(1, key(owner, 0))).unwrap();
    let bound = ledger.state_merkle_root();
    assert_ne!(before, bound);
    assert_eq!(
        ledger.role_proxies.get(&(owner, delegate)).map(|p| p.1),
        Some(KEY_ROLE_TRADE_ONLY)
    );
    // Usage alone moves the root.
    ledger.append(record(2, key(owner, 5))).unwrap();
    let used = ledger.state_merkle_root();
    assert_ne!(bound, used);
    assert_eq!(ledger.trade_key(&owner, &delegate).unwrap().usage.units, 5);
    drop(ledger);

    let mut reopened = PersistentLedger::open(&path).unwrap();
    assert_eq!(reopened.state_merkle_root(), used);
    assert_eq!(reopened.trade_key(&owner, &delegate), Some(&key(owner, 5)));
    reopened.compact_checkpoint().unwrap();
    assert_eq!(reopened.state_merkle_root(), used);
    drop(reopened);

    let compacted = PersistentLedger::open(&path).unwrap();
    assert_eq!(compacted.state_merkle_root(), used);
    assert_eq!(compacted.trade_key(&owner, &delegate), Some(&key(owner, 5)));
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// A revoke, and a bind to another role, both remove the band, on a live ledger and on
/// replay alike.
#[test]
fn a_revoke_or_another_role_removes_the_band() {
    for (name, role) in [("revoke", 0u8), ("poll", 1u8)] {
        let path = temp_wal(name);
        let (mut ledger, owner) = funded_ledger(&path);
        let delegate = keypair(2).address();
        ledger.append(record(1, key(owner, 3))).unwrap();
        let rebind = WalRecord::UpsertRestrictedKey {
            tx_id: Hash32::from_bytes([9; 32]),
            proxy_bind: Some((
                owner,
                keypair(2).public_key(),
                role,
                Hash32::from_bytes([9; 32]),
            )),
            poll: None,
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        };
        ledger.append(rebind).unwrap();
        assert_eq!(ledger.trade_key(&owner, &delegate), None);
        let root = ledger.state_merkle_root();
        drop(ledger);
        let reopened = PersistentLedger::open(&path).unwrap();
        assert_eq!(reopened.trade_key(&owner, &delegate), None);
        assert_eq!(reopened.state_merkle_root(), root);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
