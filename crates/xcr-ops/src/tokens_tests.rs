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

//! The token operations as pure functions: an issue and a send each write one record that
//! splits its fee by the supply rule, and a send to oneself keeps the units.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::tokens::{TokenIssue, sign_token_send};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, EpochId, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome};

const NOW: u64 = 1_800_000_000;

fn with_pockets(seeds: &[[u8; 32]]) -> LedgerState {
    let mut state = LedgerState::new();
    for seed in seeds {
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

fn issue_request(fee: Amount) -> NodeRpcRequest {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let m = TokenIssue::sign_new(&chain, &[1; 32], "TOK", 1_000, 2, fee, [3; 16]).unwrap();
    NodeRpcRequest::IssueToken {
        asset_id: m.asset_id,
        issuer: m.issuer,
        issuer_pubkey: m.issuer_pubkey,
        ticker: m.ticker,
        total_supply: m.total_supply,
        decimals: m.decimals,
        fee: m.fee,
        salt: m.salt,
        sig65: m.sig65,
    }
}

fn apply(
    chain: &xcr_types::ChainDomain,
    req: &NodeRpcRequest,
    state: &mut LedgerState,
    ctx: &Ctx,
) -> crate::Change {
    let Some(Outcome::Write(change)) = crate::execute(chain, req, state, ctx) else {
        panic!("a valid request writes");
    };
    for record in change.records.clone() {
        state.apply_in_memory(record, true);
    }
    change
}

/// Issue, then send, under each supply rule: each writes one record whose burned share is the
/// split's, and the balances move as asked.
#[test]
fn issue_and_send_split_their_fees_by_the_supply_rule() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    for floor in [0, 5_000] {
        let ctx = ctx(floor);
        let fee = ctx.min_fee;
        let split = crate::charge_split(floor, fee);
        let mut state = with_pockets(&[[1; 32], [2; 32]]);
        let issue = issue_request(fee);
        let NodeRpcRequest::IssueToken { asset_id, .. } = issue else {
            unreachable!()
        };
        let change = apply(&chain, &issue, &mut state, &ctx);
        assert_eq!(change.fees, vec![split]);
        let [WalRecord::UpsertToken { fee_burned, .. }] = change.records.as_slice() else {
            panic!("one token record");
        };
        assert_eq!(*fee_burned, split.burned);
        // Issuing again changes nothing.
        assert!(matches!(
            crate::execute(&chain, &issue, &state, &ctx),
            Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: true,
                ..
            }))
        ));

        let issuer = pocket_keypair(&[1; 32]).address();
        let recipient = pocket_keypair(&[2; 32]).address();
        let (sender, sender_pubkey, xfer_id, sig65) =
            sign_token_send(&chain, &[1; 32], &asset_id, &recipient, 400, fee, [4; 16]);
        let send = NodeRpcRequest::SendToken {
            xfer_id,
            asset_id,
            sender,
            sender_pubkey,
            recipient,
            units: 400,
            fee,
            salt: [4; 16],
            sig65,
        };
        let change = apply(&chain, &send, &mut state, &ctx);
        assert_eq!(change.fees, vec![split]);
        let [
            WalRecord::UpsertToken {
                balance_updates,
                fee_burned,
                ..
            },
        ] = change.records.as_slice()
        else {
            panic!("one token record");
        };
        assert_eq!(*fee_burned, split.burned);
        assert_eq!(
            balance_updates,
            &vec![(issuer, asset_id, 600), (recipient, asset_id, 400)]
        );
        assert_eq!(
            state.pockets[&issuer].state.balance,
            Amount::from_credits(50)
                .unwrap()
                .checked_sub(fee)
                .unwrap()
                .checked_sub(fee)
                .unwrap()
        );
    }
}

/// A send to oneself writes the sender's units back unchanged.
#[test]
fn a_send_to_oneself_keeps_the_units() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let fee = ctx.min_fee;
    let mut state = with_pockets(&[[1; 32]]);
    let issue = issue_request(fee);
    let NodeRpcRequest::IssueToken { asset_id, .. } = issue else {
        unreachable!()
    };
    apply(&chain, &issue, &mut state, &ctx);
    let me = pocket_keypair(&[1; 32]).address();
    let (sender, sender_pubkey, xfer_id, sig65) =
        sign_token_send(&chain, &[1; 32], &asset_id, &me, 10, fee, [5; 16]);
    let send = NodeRpcRequest::SendToken {
        xfer_id,
        asset_id,
        sender,
        sender_pubkey,
        recipient: me,
        units: 10,
        fee,
        salt: [5; 16],
        sig65,
    };
    let change = apply(&chain, &send, &mut state, &ctx);
    let [
        WalRecord::UpsertToken {
            balance_updates, ..
        },
    ] = change.records.as_slice()
    else {
        panic!("one token record");
    };
    assert_eq!(balance_updates, &vec![(me, asset_id, 1_000)]);
}
