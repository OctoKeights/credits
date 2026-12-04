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

//! The held payment operations as pure functions: a recipient with no Pocket gets one opened
//! by the claim, and the seal's refunds of two expired payments from one sender credit it
//! both amounts.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::held_payments_and_drops::{sign_held_payment_claim, sign_held_payment_create};
use xcr_contracts::keys::pocket_keypair;
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, DEFAULT_POCKET_DAILY_LIMIT, EpochId, Hash32, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::held_payments::refund_expired;
use crate::{Ctx, Outcome};

const NOW: u64 = 1_900_000_000;
const ALICE: [u8; 32] = [0xA1; 32];
const CAROL: [u8; 32] = [0xC4; 32];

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

fn hold(
    chain: &ChainDomain,
    ctx: &Ctx,
    amount: Amount,
    expiry_unix: u64,
    salt: u8,
) -> (Hash32, NodeRpcRequest) {
    let recipient = pocket_keypair(&CAROL).address();
    let (sender, sender_pubkey, claim_id, sig65) = sign_held_payment_create(
        chain,
        &ALICE,
        &recipient,
        amount,
        expiry_unix,
        ctx.min_fee,
        [salt; 16],
    )
    .unwrap();
    (
        claim_id,
        NodeRpcRequest::CreateHeldPayment {
            claim_id,
            sender,
            sender_pubkey,
            recipient,
            amount,
            expiry_unix,
            fee: ctx.min_fee,
            salt: [salt; 16],
            sig65,
        },
    )
}

#[test]
fn a_claim_opens_the_recipients_pocket_with_the_default_limit() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let mut state = with_pockets(&[ALICE], xcr(10));
    let (claim_id, create) = hold(&chain, &ctx, xcr(2), NOW + 60, 1);
    assert!(accepted(&run(&chain, &create, &mut state, &ctx)));
    let (actor, actor_pubkey, _, sig65) = sign_held_payment_claim(&chain, &CAROL, &claim_id);
    let claim = NodeRpcRequest::ClaimOrReclaimHeldPayment {
        claim_id,
        actor,
        actor_pubkey,
        sig65,
    };
    let Outcome::Write(change) = run(&chain, &claim, &mut state, &ctx) else {
        panic!("the recipient's claim writes");
    };
    assert!(change.fees.is_empty());
    assert_eq!(
        state.pockets[&actor].state,
        PocketState::new(xcr(2), DEFAULT_POCKET_DAILY_LIMIT)
    );
    // Again: already claimed, nothing written.
    assert!(matches!(
        run(&chain, &claim, &mut state, &ctx),
        Outcome::Answer(_)
    ));
}

#[test]
fn the_seals_refunds_credit_one_sender_every_expired_amount() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let mut state = with_pockets(&[ALICE], xcr(10));
    for (amount, salt) in [(xcr(2), 1), (xcr(3), 2)] {
        let (_, create) = hold(&chain, &ctx, amount, NOW + 60, salt);
        assert!(accepted(&run(&chain, &create, &mut state, &ctx)));
    }
    let alice = pocket_keypair(&ALICE).address();
    let after_holds = state.pockets[&alice].state.balance;
    assert!(refund_expired(&chain, &state, NOW + 59).is_empty());
    let records = refund_expired(&chain, &state, NOW + 60);
    assert_eq!(records.len(), 2);
    for record in records {
        state.apply_in_memory(record, true);
    }
    assert_eq!(
        state.pockets[&alice].state.balance,
        after_holds.checked_add(xcr(5)).unwrap()
    );
    assert!(state.held_payments.values().all(|h| h.closed));
    assert!(refund_expired(&chain, &state, NOW + 61).is_empty());
}
