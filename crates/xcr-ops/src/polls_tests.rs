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

//! Polls and deposit filters as pure functions: polls follow the rule table, a poll's fee
//! splits by the supply rule, delegated weight counts until its owner votes, and a deposit
//! filter is free to set.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::polls_and_deposit_filter::{
    sign_deposit_filter, sign_poll_create, sign_poll_delegate, sign_poll_vote,
};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Address, Amount, EpochId, Hash32, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::polls::POLLS_NOT_ON_THIS_NETWORK;
use crate::{Change, Ctx, Outcome};

const NOW: u64 = 1_800_000_000;
const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];

fn ctx(supply_floor_bps: u16, polls_enabled: bool) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        supply_floor_bps,
        polls_enabled,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

/// Alice holds 50 XCR and Bob 20.
fn with_pockets() -> LedgerState {
    let mut state = LedgerState::new();
    for (seed, credits) in [(ALICE, 50), (BOB, 20)] {
        let kp = pocket_keypair(&seed);
        state.apply_in_memory(
            WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(credits).unwrap(),
                    Amount::from_credits(credits).unwrap(),
                ),
            },
            true,
        );
    }
    state
}

fn poll_request(kind: u8, seed: &[u8; 32], target_id: Hash32, choice: u8) -> NodeRpcRequest {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let (actor, actor_pubkey, tx_id, sig65, title) = match kind {
        0 => {
            let (a, pk, id, sig) = sign_poll_create(
                &chain,
                seed,
                "Relay fee",
                "min_relay_fee_bits",
                600,
                NOW + 3_600,
                [6; 16],
            )
            .unwrap();
            (a, pk, id, sig, "Relay fee".to_owned())
        }
        1 => {
            let delegate = Address::from_bytes(target_id.0);
            let (a, pk, id, sig) = sign_poll_delegate(&chain, seed, &delegate, [7; 16]);
            (a, pk, id, sig, String::new())
        }
        _ => {
            let (a, pk, id, sig) = sign_poll_vote(&chain, seed, &target_id, choice).unwrap();
            (a, pk, id, sig, String::new())
        }
    };
    let salt = match kind {
        0 => [6; 16],
        1 => [7; 16],
        _ => [0; 16],
    };
    NodeRpcRequest::PollAction {
        kind,
        tx_id,
        actor,
        actor_pubkey,
        target_id,
        title,
        param_key: if kind == 0 {
            "min_relay_fee_bits".to_owned()
        } else {
            String::new()
        },
        param_value: if kind == 0 { 600 } else { 0 },
        deadline_unix: if kind == 0 { NOW + 3_600 } else { 0 },
        choice,
        salt,
        sig65,
    }
}

fn write(outcome: Option<Outcome>) -> Change {
    match outcome {
        Some(Outcome::Write(change)) => change,
        other => panic!("expected a write, got {other:?}"),
    }
}

fn apply(state: &mut LedgerState, change: Change) {
    for record in change.records {
        state.apply_in_memory(record, true);
    }
}

/// `(yes, no)` of the only poll.
fn tally(state: &LedgerState, ctx: &Ctx) -> (u64, u64) {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let Some(Outcome::Answer(NodeRpcResponse::PollSnapshot { polls, .. })) =
        crate::execute(&chain, &NodeRpcRequest::GetPollSummary, state, ctx)
    else {
        panic!("a poll summary");
    };
    (polls[0].4, polls[0].5)
}

/// Where the rule table has no polls, every poll action is refused.
#[test]
fn polls_are_refused_where_the_rules_have_none() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let state = with_pockets();
    let req = poll_request(0, &ALICE, Hash32::ZERO, 0);
    let Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted, message, ..
    })) = crate::execute(&chain, &req, &state, &ctx(0, false))
    else {
        panic!("a refused poll answers");
    };
    assert!(!accepted);
    assert_eq!(message, format!("rejected: {POLLS_NOT_ON_THIS_NETWORK}"));
}

/// Opening a poll pays the minimum fee, split by the supply rule. A delegate's vote carries
/// the delegator's weight until the delegator votes; a vote's reply carries the voter's
/// balance.
#[test]
fn poll_fee_delegation_and_votes() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    for floor in [0, 5_000] {
        let ctx = ctx(floor, true);
        let mut state = with_pockets();
        let create = poll_request(0, &ALICE, Hash32::ZERO, 0);
        let change = write(crate::execute(&chain, &create, &state, &ctx));
        assert_eq!(change.fees, vec![crate::charge_split(floor, ctx.min_fee)]);
        apply(&mut state, change);
        let NodeRpcRequest::PollAction { tx_id: poll_id, .. } = create else {
            unreachable!()
        };
        let alice = pocket_keypair(&ALICE).address();
        let bob = pocket_keypair(&BOB).address();
        let alice_bal = state.pockets[&alice].state.balance.bits();
        let bob_bal = state.pockets[&bob].state.balance.bits();

        let delegate = poll_request(1, &ALICE, Hash32::from_bytes(*bob.as_bytes()), 0);
        let change = write(crate::execute(&chain, &delegate, &state, &ctx));
        assert!(change.fees.is_empty());
        apply(&mut state, change);

        let bob_yes = poll_request(2, &BOB, poll_id, 1);
        let mut change = write(crate::execute(&chain, &bob_yes, &state, &ctx));
        let NodeRpcResponse::ContractReceipt { amount, .. } = std::mem::replace(
            &mut change.reply,
            crate::Reply::Receipt {
                contract_id: Hash32::ZERO,
                amount: Amount::ZERO,
                message: String::new(),
            },
        )
        .into_response(Hash32::ZERO) else {
            panic!("an accepted receipt");
        };
        assert_eq!(amount.bits(), bob_bal);
        apply(&mut state, change);
        assert_eq!(tally(&state, &ctx), (bob_bal + alice_bal, 0));

        let alice_no = poll_request(2, &ALICE, poll_id, 0);
        let change = write(crate::execute(&chain, &alice_no, &state, &ctx));
        apply(&mut state, change);
        assert_eq!(tally(&state, &ctx), (bob_bal, alice_bal));
    }
}

/// Setting a deposit filter is free and writes one record; the query then reports it active.
#[test]
fn deposit_filter_is_free_and_reported() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0, true);
    let mut state = with_pockets();
    let min_deposit = Amount::from_credits(1).unwrap();
    let (owner, owner_pubkey, tx_id, sig65) =
        sign_deposit_filter(&chain, &ALICE, min_deposit, false, &[], [8; 16]).unwrap();
    let req = NodeRpcRequest::SetDepositFilter {
        tx_id,
        owner,
        owner_pubkey,
        min_deposit,
        strict_allowlist_only: false,
        allowlist: Vec::new(),
        salt: [8; 16],
        sig65,
    };
    let change = write(crate::execute(&chain, &req, &state, &ctx));
    assert!(change.fees.is_empty());
    apply(&mut state, change);
    let Some(Outcome::Answer(NodeRpcResponse::DepositFilterRecord {
        active,
        min_deposit: reported,
        ..
    })) = crate::execute(
        &chain,
        &NodeRpcRequest::GetDepositFilter { owner },
        &state,
        &ctx,
    )
    else {
        panic!("a deposit filter record");
    };
    assert!(active);
    assert_eq!(reported, min_deposit);
}
