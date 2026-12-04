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

//! Deeds and endorsements as pure functions: one record each, the fee split under each supply
//! rule, and a free revoke that a repeat leaves unchanged.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::deeds_and_endorsements::{
    sign_deed_issue, sign_endorsement_issue, sign_endorsement_revoke,
};
use xcr_contracts::keys::pocket_keypair;
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, EpochId, Hash32, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome};

const NOW: u64 = 1_800_000_000;

fn ctx(supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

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

fn write(outcome: Option<Outcome>) -> Change {
    match outcome {
        Some(Outcome::Write(change)) => change,
        other => panic!("expected a write, got {other:?}"),
    }
}

/// Minting a deed writes one record that debits the actor's fee, split by the supply rule.
#[test]
fn deed_mint_writes_one_record_and_splits_its_fee() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let recipient = pocket_keypair(&[2; 32]).address();
    for floor in [0, 5_000] {
        let ctx = ctx(floor);
        let state = with_pockets(&[[1; 32], [2; 32]]);
        let content_hash = Hash32::from_bytes([7; 32]);
        let (actor, actor_pubkey, deed_id, sig65) = sign_deed_issue(
            &chain,
            &[1; 32],
            &recipient,
            "art",
            "first",
            content_hash,
            ctx.min_fee,
            [1; 16],
        )
        .unwrap();
        let req = NodeRpcRequest::IssueOrTransferDeed {
            is_transfer: false,
            tx_id: deed_id,
            deed_id,
            actor,
            actor_pubkey,
            recipient,
            collection: "art".to_owned(),
            title: "first".to_owned(),
            content_hash,
            fee: ctx.min_fee,
            salt: [1; 16],
            sig65,
        };
        let change = write(crate::execute(&chain, &req, &state, &ctx));
        let split = crate::charge_split(floor, ctx.min_fee);
        assert_eq!(change.fees, vec![split]);
        let [
            WalRecord::UpsertDeedOrEndorsement {
                deed: Some(deed),
                pocket_updates,
                fee_burned,
                ..
            },
        ] = change.records.as_slice()
        else {
            panic!("one deed record");
        };
        assert_eq!(deed.owner, recipient);
        assert_eq!(*fee_burned, split.burned);
        assert_eq!(
            pocket_updates[0],
            (
                actor,
                Amount::from_credits(50)
                    .unwrap()
                    .checked_sub(ctx.min_fee)
                    .unwrap()
            )
        );
    }
}

/// An endorsement costs a fee to issue; revoking it is free, and revoking it again changes
/// nothing.
#[test]
fn endorsement_revoke_is_free_and_idempotent() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let mut state = with_pockets(&[[1; 32], [2; 32]]);
    let subject = pocket_keypair(&[2; 32]).address();
    let (endorser, endorser_pubkey, endorsement_id, sig65) = sign_endorsement_issue(
        &chain,
        &[1; 32],
        &subject,
        "kyc",
        Hash32::from_bytes([3; 32]),
        NOW + 1_000,
        ctx.min_fee,
        [2; 16],
    )
    .unwrap();
    let issue = NodeRpcRequest::IssueOrRevokeEndorsement {
        is_revoke: false,
        tx_id: endorsement_id,
        endorsement_id,
        endorser,
        endorser_pubkey,
        subject,
        schema: "kyc".to_owned(),
        claim_commitment: Hash32::from_bytes([3; 32]),
        expiry_unix: NOW + 1_000,
        fee: ctx.min_fee,
        salt: [2; 16],
        sig65,
    };
    let change = write(crate::execute(&chain, &issue, &state, &ctx));
    assert_eq!(change.fees.len(), 1);
    for record in change.records {
        state.apply_in_memory(record, true);
    }

    let (_, _, rev_id, rev_sig) = sign_endorsement_revoke(&chain, &[1; 32], &endorsement_id);
    let revoke = NodeRpcRequest::IssueOrRevokeEndorsement {
        is_revoke: true,
        tx_id: rev_id,
        endorsement_id,
        endorser,
        endorser_pubkey,
        subject,
        schema: String::new(),
        claim_commitment: Hash32::ZERO,
        expiry_unix: 0,
        fee: Amount::ZERO,
        salt: [0; 16],
        sig65: rev_sig,
    };
    let change = write(crate::execute(&chain, &revoke, &state, &ctx));
    assert!(change.fees.is_empty());
    let [
        WalRecord::UpsertDeedOrEndorsement {
            endorsement: Some(e),
            pocket_updates,
            ..
        },
    ] = change.records.as_slice()
    else {
        panic!("one endorsement record");
    };
    assert!(e.revoked);
    assert!(pocket_updates.is_empty());
    for record in change.records {
        state.apply_in_memory(record, true);
    }
    assert!(matches!(
        crate::execute(&chain, &revoke, &state, &ctx),
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: true,
            ..
        }))
    ));
}
