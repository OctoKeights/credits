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

//! The burn operation as a pure function: a coin burn takes the amount and the fee from the
//! burner and counts the amount as burned on top of the fee's burned share, and the same burn
//! is recorded once.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::held_payments_and_drops::{burn_receipt_digest, sign_burn_receipt_with_fee};
use xcr_contracts::keys::{pocket_keypair, sign_self_contained};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, EpochId, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome, charge_split};

const ALICE: [u8; 32] = [0xA1; 32];

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

#[test]
fn a_coin_burn_burns_the_amount_and_the_fees_burned_share_once() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    let ctx = Ctx {
        supply_floor_bps: 0,
        ..Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000)
    };
    let kp = pocket_keypair(&ALICE);
    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertPocket {
            address: kp.address(),
            public_key: kp.public_key(),
            state: PocketState::new(xcr(10), xcr(10)),
        },
        true,
    );
    let fee = ctx.min_fee;
    let amount = xcr(2);
    let (burner, burner_pubkey, burn_id, sig65) =
        sign_burn_receipt_with_fee(&chain, &ALICE, None, amount.bits(), "gone", fee, [3; 16])
            .unwrap();
    let req = NodeRpcRequest::BurnWithReceipt {
        burn_id,
        burner,
        burner_pubkey,
        asset_id: None,
        amount_bits_or_units: amount.bits(),
        memo: "gone".to_owned(),
        fee,
        salt: [3; 16],
        sig65,
    };
    let Some(Outcome::Write(change)) = crate::execute(&chain, &req, &state, &ctx) else {
        panic!("a valid burn writes");
    };
    let split = charge_split(0, fee);
    assert_eq!(change.fees, vec![split]);
    let [
        WalRecord::UpsertHeldGiftOrBurn {
            pocket_updates,
            total_burned_delta,
            ..
        },
    ] = &change.records[..]
    else {
        panic!("one burn record: {:?}", change.records);
    };
    let left = xcr(10)
        .checked_sub(amount)
        .unwrap()
        .checked_sub(fee)
        .unwrap();
    assert_eq!(pocket_updates, &vec![(burner, left)]);
    assert_eq!(
        *total_burned_delta,
        amount.checked_add(split.burned).unwrap()
    );
    for record in change.records {
        state.apply_in_memory(record, true);
    }

    // The same burn again changes nothing.
    let again = crate::execute(&chain, &req, &state, &ctx);
    assert!(matches!(
        again,
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: true,
            ..
        }))
    ));
    assert_eq!(state.pockets[&burner].state.balance, left);
}

/// A signature over the burn id alone, or over the fee digest of another network, does not
/// burn. The id does not name the chain.
#[test]
fn a_burn_signature_from_another_network_or_over_the_id_alone_is_refused() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    let ctx = Ctx {
        supply_floor_bps: 0,
        ..Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000)
    };
    let mut kp = pocket_keypair(&ALICE);
    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertPocket {
            address: kp.address(),
            public_key: kp.public_key(),
            state: PocketState::new(xcr(10), xcr(10)),
        },
        true,
    );
    let fee = ctx.min_fee;
    let amount = xcr(2);
    let burner = kp.address();
    let burn_id = burn_receipt_digest(&burner, None, amount.bits(), "gone", &[3; 16]);
    let raw_sig = sign_self_contained(&mut kp, burn_id.as_bytes());
    let raw = NodeRpcRequest::BurnWithReceipt {
        burn_id,
        burner,
        burner_pubkey: kp.public_key(),
        asset_id: None,
        amount_bits_or_units: amount.bits(),
        memo: "gone".to_owned(),
        fee,
        salt: [3; 16],
        sig65: raw_sig,
    };
    let refused = crate::execute(&chain, &raw, &state, &ctx);
    assert!(
        matches!(
            refused,
            Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }))
        ),
        "a signature over the id alone burned"
    );

    let other = NetworkProfile::Mainnet.chain_domain();
    let (burner, burner_pubkey, burn_id, sig65) =
        sign_burn_receipt_with_fee(&other, &ALICE, None, amount.bits(), "gone", fee, [3; 16])
            .unwrap();
    let foreign = NodeRpcRequest::BurnWithReceipt {
        burn_id,
        burner,
        burner_pubkey,
        asset_id: None,
        amount_bits_or_units: amount.bits(),
        memo: "gone".to_owned(),
        fee,
        salt: [3; 16],
        sig65,
    };
    let refused = crate::execute(&chain, &foreign, &state, &ctx);
    assert!(
        matches!(
            refused,
            Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }))
        ),
        "a burn signed for another network burned here"
    );
    assert_eq!(state.pockets[&burner].state.balance, xcr(10));
}
