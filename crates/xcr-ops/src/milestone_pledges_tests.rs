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

//! Milestone pledge settlement as a pure function: two pledges that pay one Pocket at the same
//! seal credit it twice, each record building on the one before, and a pledge whose
//! beneficiary has no Pocket waits.

use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::milestone_pledges::Tranche;
use xcr_state::{
    LedgerState, MILESTONE_COMPLETED, MILESTONE_FUNDED, StoredMilestonePledge, WalRecord,
};
use xcr_types::{Address, Amount, Hash32, PocketState};

const NOW: u64 = 1_800_000_000;

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn funded(id: u8, beneficiary: Address, backer: Address, pot: Amount) -> WalRecord {
    WalRecord::UpsertMilestonePledge {
        tx_id: Hash32::from_bytes([id; 32]),
        pledge: StoredMilestonePledge {
            group_pledge_id: Hash32::from_bytes([id; 32]),
            creator: beneficiary,
            beneficiary,
            title: format!("P{id}"),
            goal_amount: pot,
            deadline_unix: NOW + 3_600,
            status: MILESTONE_FUNDED,
            tranches: vec![Tranche {
                share_bps: 10_000,
                unlock_unix: 0,
            }],
            released_tranches: 0,
            pledges: vec![(backer, pot)],
            vetoes: Vec::new(),
            owed: Vec::new(),
            closed_unix: 0,
        },
        pocket_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    }
}

fn state_with(pockets: &[Address], pledges: Vec<WalRecord>) -> LedgerState {
    let mut state = LedgerState::new();
    for (i, addr) in pockets.iter().enumerate() {
        state.apply_in_memory(
            WalRecord::UpsertPocket {
                address: *addr,
                public_key: pocket_keypair(&[i as u8 + 1; 32]).public_key(),
                state: PocketState::new(xcr(50), xcr(50)),
            },
            true,
        );
    }
    for record in pledges {
        state.apply_in_memory(record, true);
    }
    state
}

/// Two funded pledges with one beneficiary: the second record's credit includes the first's.
#[test]
fn two_pledges_paying_one_pocket_credit_it_twice() {
    let ben = pocket_keypair(&[1; 32]).address();
    let backer = pocket_keypair(&[2; 32]).address();
    let mut state = state_with(
        &[ben, backer],
        vec![
            funded(7, ben, backer, xcr(3)),
            funded(8, ben, backer, xcr(4)),
        ],
    );
    let records = crate::milestone_pledges::settle(&state, NOW);
    let credits: Vec<_> = records
        .iter()
        .map(|r| match r {
            WalRecord::UpsertMilestonePledge {
                pledge,
                pocket_updates,
                ..
            } => {
                assert_eq!(pledge.status, MILESTONE_COMPLETED);
                assert_eq!(pledge.closed_unix, NOW);
                pocket_updates.clone()
            }
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(credits, vec![vec![(ben, xcr(53))], vec![(ben, xcr(57))]]);
    for record in records {
        state.apply_in_memory(record, true);
    }
    assert_eq!(state.pockets[&ben].state.balance, xcr(57));
    // Nothing is left to pay.
    assert!(crate::milestone_pledges::settle(&state, NOW + 1).is_empty());
}

/// A beneficiary with no Pocket is not paid; the pledge writes nothing and waits.
#[test]
fn a_beneficiary_without_a_pocket_waits() {
    let ben = pocket_keypair(&[1; 32]).address();
    let backer = pocket_keypair(&[2; 32]).address();
    let state = state_with(&[backer], vec![funded(7, ben, backer, xcr(3))]);
    assert!(crate::milestone_pledges::settle(&state, NOW).is_empty());
}
