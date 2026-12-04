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

//! The drop operations as pure functions: a Pocket claims one share once, a new claimant's
//! Pocket is opened by the claim, and the creator takes back what is left only after expiry.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::held_payments_and_drops::{
    sign_drop_claim, sign_drop_create, sign_drop_reclaim,
};
use xcr_contracts::keys::pocket_keypair;
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome, charge_split};

const NOW: u64 = 1_900_000_000;
const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB0; 32];
const SECRET: [u8; 32] = [0x5E; 32];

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

fn claim(chain: &ChainDomain, drop_id: &xcr_types::Hash32, seed: &[u8; 32]) -> NodeRpcRequest {
    let c = sign_drop_claim(chain, &SECRET, drop_id, seed);
    NodeRpcRequest::ClaimDrop {
        drop_id: *drop_id,
        claimant: c.claimant,
        claimant_pubkey: c.claimant_pubkey,
        claimant_sig: c.claimant_sig,
        claim_pubkey: c.claim_pubkey,
        claim_sig: c.claim_sig,
    }
}

#[test]
fn a_drop_pays_each_pocket_once_and_the_rest_back_after_expiry() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(5_000);
    let fee = ctx.min_fee;
    let mut state = with_pockets(&[ALICE], xcr(10));
    let expiry = NOW + 60;
    let (creator, creator_pubkey, drop_id, claim_key_root, _, sig65) =
        sign_drop_create(&chain, &ALICE, xcr(1), 3, SECRET, expiry, fee).unwrap();
    let create = NodeRpcRequest::CreateDrop {
        drop_id,
        creator,
        creator_pubkey,
        each_amount: xcr(1),
        max_claims: 3,
        claim_key_root,
        expiry_unix: expiry,
        fee,
        sig65,
    };
    let Outcome::Write(change) = run(&chain, &create, &mut state, &ctx) else {
        panic!("a drop is funded");
    };
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);
    let funded = state.pockets[&creator].state.balance;

    let bob = claim(&chain, &drop_id, &BOB);
    assert!(matches!(
        run(&chain, &bob, &mut state, &ctx),
        Outcome::Write(_)
    ));
    let bob_address = pocket_keypair(&BOB).address();
    assert_eq!(state.pockets[&bob_address].state.balance, xcr(1));
    // The same claim again is already done, and nothing more is paid.
    assert!(matches!(
        run(&chain, &bob, &mut state, &ctx),
        Outcome::Answer(_)
    ));
    assert_eq!(state.drops[&drop_id].remaining_claims, 2);

    let (creator, creator_pubkey, sig65) = sign_drop_reclaim(&chain, &ALICE, &drop_id);
    let reclaim = NodeRpcRequest::ReclaimDrop {
        drop_id,
        creator,
        creator_pubkey,
        sig65,
    };
    assert!(!accepted(&run(&chain, &reclaim, &mut state, &ctx)));
    let late = Ctx {
        now_unix: expiry,
        ..ctx
    };
    assert!(!accepted(&run(
        &chain,
        &claim(&chain, &drop_id, &ALICE),
        &mut state,
        &late
    )));
    assert!(accepted(&run(&chain, &reclaim, &mut state, &late)));
    assert_eq!(
        state.pockets[&creator].state.balance,
        funded.checked_add(xcr(2)).unwrap()
    );
}
