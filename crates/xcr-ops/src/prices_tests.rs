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

//! The price operations as pure functions: a reporter's new report replaces its last in the
//! reference price the receipt quotes, and a local-currency payment pays the recipient the
//! coins the amount is worth at that price.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::price_feeds::{sign_local_currency_payment, sign_price_report};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome, Reply, charge_split};

const NOW: u64 = 1_900_000_000;
const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB0; 32];
const FEED: &str = "USD";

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

fn report(chain: &ChainDomain, seed: &[u8; 32], price_micros: u64, at: u64) -> NodeRpcRequest {
    let (reporter, reporter_pubkey, tx_id, sig65) =
        sign_price_report(chain, seed, FEED, price_micros, at).unwrap();
    NodeRpcRequest::SubmitPriceReport {
        tx_id,
        reporter,
        reporter_pubkey,
        feed_id: FEED.to_owned(),
        price_micros,
        timestamp_unix: at,
        sig65,
    }
}

#[allow(irrefutable_let_patterns)]
fn message(outcome: Outcome) -> String {
    let Outcome::Write(change) = outcome else {
        panic!("a report writes: {outcome:?}");
    };
    let Reply::Receipt { message, .. } = change.reply else {
        panic!("an accepted receipt");
    };
    message
}

#[test]
fn a_new_report_replaces_the_reporters_last_and_a_payment_uses_the_median() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(5_000);
    let mut state = with_pockets(&[ALICE, BOB], xcr(10));
    let first = report(&chain, &ALICE, 2_000_000, NOW);
    assert!(message(run(&chain, &first, &mut state, &ctx)).contains("2.000000 (1 reporters)"));
    // Within a minute of the last report: refused.
    let soon = report(&chain, &ALICE, 4_000_000, NOW + 59);
    assert!(!accepted(&run(&chain, &soon, &mut state, &ctx)));
    let later = report(&chain, &ALICE, 4_000_000, NOW + 60);
    assert!(message(run(&chain, &later, &mut state, &ctx)).contains("4.000000 (1 reporters)"));

    // 8.00 at 4.000000 a coin is 2 XCR.
    let recipient = pocket_keypair(&BOB).address();
    let fee = ctx.min_fee;
    let (payer, payer_pubkey, tx_id, sig65) =
        sign_local_currency_payment(&chain, &ALICE, &recipient, FEED, 800, xcr(3), fee, [9; 16])
            .unwrap();
    let pay = NodeRpcRequest::LocalCurrencyPayment {
        tx_id,
        payer,
        payer_pubkey,
        recipient,
        feed_id: FEED.to_owned(),
        fiat_cents: 800,
        max_xcr_spend: xcr(3),
        fee,
        salt: [9; 16],
        sig65,
    };
    let Outcome::Write(change) = run(&chain, &pay, &mut state, &ctx) else {
        panic!("the payment writes");
    };
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);
    assert_eq!(state.pockets[&recipient].state.balance, xcr(12));
    assert_eq!(
        state.pockets[&payer].state.balance,
        xcr(8).checked_sub(fee).unwrap()
    );

    let Some(Outcome::Answer(NodeRpcResponse::PoolsAndPricesSnapshot { feeds, .. })) =
        crate::execute(&chain, &NodeRpcRequest::GetPoolsAndPrices, &state, &ctx)
    else {
        panic!("a snapshot");
    };
    assert_eq!(feeds, vec![(FEED.to_owned(), 4_000_000, 1, NOW + 60)]);
}
