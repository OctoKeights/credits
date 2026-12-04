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

//! Handles as pure functions: their fees are split by `charge_split` (burned when charged
//! without a supply floor, left whole for the seal with one), and release follows the rule
//! table.

use xcr_consensus::{HandleExpiryRules, NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::onchain_names::{sign_handle_register, sign_handle_release};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, EpochId, FeeSplit, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome};

const NOW: u64 = 1_800_000_000;

fn ctx(supply_floor_bps: u16, handle_expiry: HandleExpiryRules) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        supply_floor_bps,
        handle_expiry,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn with_pocket(seed: &[u8; 32]) -> LedgerState {
    let mut state = LedgerState::new();
    let kp = pocket_keypair(seed);
    state.apply_in_memory(
        WalRecord::UpsertPocket {
            address: kp.address(),
            public_key: kp.public_key(),
            state: PocketState::new(
                Amount::from_credits(50).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        },
        true,
    );
    state
}

fn register_request() -> NodeRpcRequest {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let (normalized_name, actor, actor_pubkey, fee, tx_id, sig65) =
        sign_handle_register(&chain, &[1; 32], "@alice.xcr", "").unwrap();
    NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer: false,
        tx_id,
        normalized_name,
        actor,
        actor_pubkey,
        target_owner: actor,
        stealth_uri: String::new(),
        fee,
        salt: [0; 16],
        sig65,
    }
}

/// A registration writes one record whose fee is split by [`crate::charge_split`]: without a
/// supply floor its burned share burns when charged; with one nothing burns and the whole fee
/// waits for the seal.
#[test]
fn handle_fees_follow_the_supply_rule_when_charged() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let req = register_request();
    let NodeRpcRequest::RegisterOrTransferHandle { fee, .. } = req else {
        unreachable!()
    };
    for floor in [0, 5_000] {
        let state = with_pocket(&[1; 32]);
        let Some(Outcome::Write(change)) = crate::execute(
            &chain,
            &req,
            &state,
            &ctx(floor, HandleExpiryRules::FIVE_YEARS),
        ) else {
            panic!("a valid registration writes");
        };
        let split = crate::charge_split(floor, fee);
        assert_eq!(change.fees, vec![split]);
        let [WalRecord::UpsertHandle { fee_burned, .. }] = change.records.as_slice() else {
            panic!("one handle record");
        };
        assert_eq!(*fee_burned, split.burned);
        if floor == 0 {
            assert_eq!(split, FeeSplit::compute(fee));
            assert!(!fee_burned.is_zero());
        } else {
            assert!(fee_burned.is_zero());
            assert_eq!(split.unburned(), fee);
        }
    }
}

/// A release is refused before the rule table turns release on, and writes one record after.
#[test]
fn release_follows_the_rule_table() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let mut state = with_pocket(&[1; 32]);
    let on = ctx(0, HandleExpiryRules::FIVE_YEARS);
    let Some(Outcome::Write(change)) = crate::execute(&chain, &register_request(), &state, &on)
    else {
        panic!("a valid registration writes");
    };
    for record in change.records {
        state.apply_in_memory(record, true);
    }
    let (normalized_name, owner, owner_pubkey, tx_id, sig65) =
        sign_handle_release(&chain, &[1; 32], "@alice.xcr", on.min_fee, [3; 16]).unwrap();
    let release = NodeRpcRequest::ReleaseHandle {
        tx_id,
        normalized_name,
        owner,
        owner_pubkey,
        fee: on.min_fee,
        salt: [3; 16],
        sig65,
    };
    let off = ctx(0, HandleExpiryRules::OFF);
    let Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted, message, ..
    })) = crate::execute(&chain, &release, &state, &off)
    else {
        panic!("a refused release answers");
    };
    assert!(!accepted);
    assert_eq!(
        message,
        "rejected: handle release is not active on this network yet"
    );
    let Some(Outcome::Write(change)) = crate::execute(&chain, &release, &state, &on) else {
        panic!("a valid release writes");
    };
    assert!(matches!(
        change.records.as_slice(),
        [WalRecord::ReleaseHandle { .. }]
    ));
    assert_eq!(change.fees, vec![FeeSplit::compute(on.min_fee)]);
}
