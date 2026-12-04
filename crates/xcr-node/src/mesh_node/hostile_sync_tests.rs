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

//! Contract-state records arrive from a peer during catch-up sync as tagged bytes. Hostile
//! records (random, cut short, changed, under any tag) are refused or read; parsing never
//! panics.

use std::panic::{AssertUnwindSafe, catch_unwind};

use xcr_storage::WalRecord;
use xcr_types::{Address, Amount, EpochId, Hash32};

use super::wan_sync::parse_synced_contracts;

fn samples() -> Vec<WalRecord> {
    vec![
        WalRecord::RecordFastFinality {
            tx_id: Hash32::from_bytes([1; 32]),
            sender: Address::from_bytes([2; 32]),
            new_nonce: 3,
            new_balance: Amount::from_bits(4),
            new_daily_spent: Amount::from_bits(5),
            day_index: 6,
            recipient_stealth: Address::from_bytes([7; 32]),
            stealth_amount: Amount::from_bits(8),
            fee_worker: Amount::from_bits(9),
            fee_burned: Amount::from_bits(10),
            nullifier: Some(Hash32::from_bytes([11; 32])),
            epoch: xcr_types::EpochId(0),
        },
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(4),
            minted_emission: Amount::from_bits(100),
            worker_fees: Amount::from_bits(2),
            burned_fees: Amount::from_bits(1),
            payouts: (0..5)
                .map(|i| {
                    (
                        Address::from_bytes([i; 32]),
                        Amount::from_bits(u64::from(i)),
                    )
                })
                .collect(),
        },
        WalRecord::UpsertVault {
            owner: Address::from_bytes([3; 32]),
            timelock_ms: 86_400_000,
            balance: Amount::from_bits(50),
            guardian_threshold: 2,
            pq_guardian_root: Hash32::from_bytes([4; 32]),
        },
        WalRecord::KeepStealthRemainder {
            one_time_address: Address::from_bytes([5; 32]),
            amount: Amount::from_bits(6),
        },
    ]
}

#[test]
fn hostile_synced_contract_records_never_panic() {
    let mut state = 0x5359_4e43_0007u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    for record in samples() {
        let valid = record.to_tagged_bytes();
        assert_eq!(
            parse_synced_contracts(std::slice::from_ref(&valid)),
            Some(vec![record])
        );
        let len = valid.len();
        for _ in 0..4_000 {
            let mut m = valid.clone();
            match next() % 5 {
                0 => m.truncate((next() as usize) % (len + 1)),
                1 => {
                    for _ in 0..=next() % 4 {
                        let i = (next() as usize) % len;
                        m[i] = next() as u8;
                    }
                }
                2 if len >= 5 => {
                    let i = (next() as usize) % (len - 3);
                    m[i..i + 4].fill(0xff);
                }
                3 => m[0] = next() as u8,
                _ => m.extend((0..1 + next() % 32).map(|_| next() as u8)),
            }
            inputs.push(m);
        }
    }
    // Random payloads under every tag.
    for tag in 0..=u8::MAX {
        for _ in 0..60 {
            let mut m = vec![tag];
            m.extend((0..next() % 400).map(|_| next() as u8));
            inputs.push(m);
        }
    }
    inputs.push(Vec::new());
    for input in inputs {
        let hex: String = input.iter().map(|b| format!("{b:02x}")).collect();
        let records = [input];
        assert!(
            catch_unwind(AssertUnwindSafe(|| parse_synced_contracts(&records))).is_ok(),
            "a synced record panicked: {hex}"
        );
    }
}
