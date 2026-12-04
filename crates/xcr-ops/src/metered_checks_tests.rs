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

//! The metered cheque operation as a pure function: a cash writes one record that debits the
//! drawer amount plus fee and credits the payee, and, unlike a plain cheque, never opens a
//! Pocket for a payee who has none.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::metered_checks::{MeterReading, MeteredCheck, meter_keypair, sign_metered_cash};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, EpochId, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome};

const NOW: u64 = 1_800_000_000;
const DRAWER: [u8; 32] = [1; 32];
const PAYEE: [u8; 32] = [2; 32];
const METER: [u8; 32] = [3; 32];

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_pockets(seeds: &[[u8; 32]]) -> LedgerState {
    let mut state = LedgerState::new();
    for seed in seeds {
        let kp = pocket_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(xcr(50), xcr(50)),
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
        hybrid_accounts_only: false,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn cash_request() -> NodeRpcRequest {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let chk = MeteredCheck::issue(
        &chain,
        &DRAWER,
        pocket_keypair(&PAYEE).address(),
        xcr(10),
        NOW + 3_600,
        meter_keypair(&METER).public_key(),
        [4; 16],
    )
    .unwrap();
    let reading = MeterReading::sign(&chain, &METER, &chk, xcr(4), None).unwrap();
    let (payee_pk, sig) = sign_metered_cash(&chain, &PAYEE, &chk, &reading, xcr(3)).unwrap();
    NodeRpcRequest::CashOrCancelMeteredCheck {
        is_cancel: false,
        check_bytes: chk.to_bytes(),
        check_id: chk.check_id,
        actor_pubkey: payee_pk,
        actual_amount: xcr(3),
        reading_amount: reading.cumulative_amount,
        reading_sig: reading.meter_sig,
        actor_sig: sig,
    }
}

/// A cash debits the drawer first, then credits the payee, in one record whose fee splits by
/// the supply rule.
#[test]
fn a_cash_pays_the_payee_in_one_record() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let state = with_pockets(&[DRAWER, PAYEE]);
    let req = cash_request();
    for floor in [0, 5_000] {
        let ctx = ctx(floor);
        let Some(Outcome::Write(change)) = crate::execute(&chain, &req, &state, &ctx) else {
            panic!("a valid cash writes");
        };
        let split = crate::charge_split(floor, ctx.min_fee);
        assert_eq!(change.fees, vec![split]);
        let [
            WalRecord::SettleCheck {
                pocket_updates,
                fee_burned,
                auto_onboard_pocket: None,
                ..
            },
        ] = change.records.as_slice()
        else {
            panic!("one check record");
        };
        assert_eq!(*fee_burned, split.burned);
        assert_eq!(
            pocket_updates,
            &vec![
                (
                    pocket_keypair(&DRAWER).address(),
                    xcr(47).checked_sub(ctx.min_fee).unwrap()
                ),
                (pocket_keypair(&PAYEE).address(), xcr(53)),
            ]
        );
    }
}

/// A payee with no Pocket is refused rather than given one.
#[test]
fn a_payee_without_a_pocket_is_refused() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let state = with_pockets(&[DRAWER]);
    let Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted: false,
        message,
        ..
    })) = crate::execute(&chain, &cash_request(), &state, &ctx(0))
    else {
        panic!("refused");
    };
    assert_eq!(
        message,
        "rejected: the payee has no Pocket to be paid into (open one, then cash again)"
    );
}
