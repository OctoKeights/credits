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

//! The restricted key operations as pure functions: the owner's bind of a poll-only key pays
//! the fee split by the supply rule and is then the key in force, and a trade-only key cannot
//! be bound without its limits.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::{pocket_keypair, sign_self_contained};
use xcr_contracts::restricted_keys::{
    KEY_ROLE_POLL_ONLY, KEY_ROLE_TRADE_ONLY, restricted_key_bind_digest,
    restricted_key_signing_digest,
};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, Hash32, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::restricted_keys::TRADE_KEY_NEEDS_LIMITS;
use crate::{Ctx, Outcome, charge_split};

const NOW: u64 = 1_900_000_000;
const ALICE: [u8; 32] = [0xA1; 32];
const HELPER: [u8; 32] = [0x4E; 32];

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_pockets(seeds: &[[u8; 32]], balance: Amount) -> LedgerState {
    let mut state = LedgerState::new();
    for seed in seeds {
        let kp = pocket_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(balance, balance),
            },
            true,
        );
    }
    state
}

fn ctx(supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn run(chain: &ChainDomain, req: &NodeRpcRequest, state: &mut LedgerState, ctx: &Ctx) -> Outcome {
    let outcome = crate::execute(chain, req, state, ctx).expect("an operation");
    if let Outcome::Write(change) = &outcome {
        for record in change.records.clone() {
            state.apply_in_memory(record, true);
        }
    }
    outcome
}

fn accepted(outcome: &Outcome) -> bool {
    match outcome {
        Outcome::Write(_) => true,
        Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => *accepted,
        Outcome::Answer(_) => false,
    }
}

fn bind(chain: &ChainDomain, role: u8, fee: Amount) -> NodeRpcRequest {
    let mut kp = pocket_keypair(&ALICE);
    let owner = kp.address();
    let proxy_pubkey = pocket_keypair(&HELPER).public_key();
    let salt = [role; 16];
    let tx_id = restricted_key_bind_digest(chain, &owner, &proxy_pubkey, role, &salt);
    let sig65 = sign_self_contained(
        &mut kp,
        restricted_key_signing_digest(chain, &tx_id, fee).as_bytes(),
    );
    NodeRpcRequest::BindOrUseRestrictedKey {
        is_execute: false,
        tx_id,
        owner,
        actor_pubkey: kp.public_key(),
        proxy_pubkey,
        role,
        target_id: Hash32::from_bytes([0; 32]),
        vote_choice_or_side: 0,
        units: 0,
        price_bits: 0,
        fee,
        salt,
        sig65,
    }
}

#[test]
fn a_poll_only_bind_is_in_force_and_a_trade_only_one_needs_its_limits() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(5_000);
    let fee = ctx.min_fee;
    let mut state = with_pockets(&[ALICE], xcr(10));

    let trade = run(
        &chain,
        &bind(&chain, KEY_ROLE_TRADE_ONLY, fee),
        &mut state,
        &ctx,
    );
    assert!(!accepted(&trade));
    assert!(matches!(
        trade,
        Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted: false, ref message, .. })
            if *message == format!("rejected: {TRADE_KEY_NEEDS_LIMITS}")
    ));

    let Outcome::Write(change) = run(
        &chain,
        &bind(&chain, KEY_ROLE_POLL_ONLY, fee),
        &mut state,
        &ctx,
    ) else {
        panic!("the owner's bind writes");
    };
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);
    let owner = pocket_keypair(&ALICE).address();
    let delegate = pocket_keypair(&HELPER).address();
    let info = crate::execute(
        &chain,
        &NodeRpcRequest::GetRestrictedKey { owner, delegate },
        &state,
        &ctx,
    );
    assert!(matches!(
        info,
        Some(Outcome::Answer(NodeRpcResponse::RestrictedKeyInfo { found: true, role, .. }))
            if role == KEY_ROLE_POLL_ONLY
    ));
}
