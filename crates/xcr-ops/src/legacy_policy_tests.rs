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

//! The inheritance plan operations as pure functions: a plan costs the fee split by the supply
//! rule, a check-in records its id and restarts the count, and the seal starts a claim's grace
//! countdown only once the plan's inactivity window has passed.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::legacy_and_vault::{
    build_direct_legacy_allocation, heartbeat_ping_digest, legacy_set_policy_digest,
    sign_vault_or_legacy_owner,
};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, Hash32, LegacySplitPolicy, PocketState};
use xcr_wire::rpc::NodeRpcRequest;
use xcr_wire::rpc_vault_and_legacy::{HeartbeatPingWire, LegacySetPolicyWire};

use crate::legacy_policy::{begin_claim, execute_at_epoch};
use crate::{Ctx, Outcome, charge_split};

const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB0; 32];

fn apply(outcome: Outcome, state: &mut LedgerState) -> crate::Change {
    let Outcome::Write(change) = outcome else {
        panic!("writes: {outcome:?}");
    };
    for record in change.records.clone() {
        state.apply_in_memory(record, true);
    }
    change
}

fn heartbeat(chain: &ChainDomain, epoch: EpochId) -> NodeRpcRequest {
    let mut kp = pocket_keypair(&ALICE);
    let owner = kp.address();
    let salt = [epoch.0 as u8; 16];
    let tx_id = heartbeat_ping_digest(chain, &owner, epoch, &salt);
    NodeRpcRequest::HeartbeatPing(HeartbeatPingWire {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        epoch,
        salt,
        sig: sign_vault_or_legacy_owner(&mut kp, &tx_id),
    })
}

#[test]
fn a_plans_claim_starts_only_after_its_inactivity_window() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    let ctx = Ctx {
        supply_floor_bps: 5_000,
        ..Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000)
    };
    let mut kp = pocket_keypair(&ALICE);
    let owner = kp.address();
    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertPocket {
            address: owner,
            public_key: kp.public_key(),
            state: PocketState::new(
                Amount::from_credits(10).unwrap(),
                Amount::from_credits(10).unwrap(),
            ),
        },
        true,
    );
    let window = ctx.legacy_window;
    let policy = LegacySplitPolicy {
        owner,
        allocations: vec![
            build_direct_legacy_allocation(pocket_keypair(&BOB).address(), 10_000).unwrap(),
        ],
        inactivity_epochs: window.min_inactivity_epochs,
        grace_epochs: window.min_grace_epochs,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    let fee = ctx.min_fee;
    let salt = [9; 16];
    let tx_id = legacy_set_policy_digest(&chain, &owner, false, Some(&policy), fee, &salt);
    let set = NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        clear: false,
        policy: Some(policy),
        fee,
        salt,
        sig: sign_vault_or_legacy_owner(&mut kp, &tx_id),
    });
    let start = EpochId(10);
    let change = apply(
        execute_at_epoch(&chain, &set, &state, &ctx, start).unwrap(),
        &mut state,
    );
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);

    // A check-in a few epochs later restarts the count from there.
    let ping_at = EpochId(start.0 + 3);
    let change = apply(
        execute_at_epoch(&chain, &heartbeat(&chain, ping_at), &state, &ctx, ping_at).unwrap(),
        &mut state,
    );
    assert!(matches!(
        &change.records[0],
        WalRecord::RecordSpentNullifiers { .. }
    ));
    assert_eq!(state.legacy_states[&owner].last_active_epoch, ping_at.0);

    let due = EpochId(ping_at.0 + window.min_inactivity_epochs);
    assert!(matches!(
        begin_claim(&owner, &state, EpochId(due.0 - 1)),
        Outcome::Answer(_)
    ));
    apply(begin_claim(&owner, &state, due), &mut state);
    assert_eq!(state.legacy_states[&owner].claim_started_epoch, Some(due.0));
}
