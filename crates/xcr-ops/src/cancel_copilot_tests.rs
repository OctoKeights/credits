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

//! The co-pilot registration as a pure function: one record that takes the fee, split by the
//! supply rule, and a replacement that waits for the longest cancel window from the seal's
//! time.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::cancel_copilot::{CopilotChange, sign_copilot_register};
use xcr_contracts::keys::pocket_keypair;
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, Hash32, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome};

const NOW: u64 = 1_900_000_000;
const OWNER: [u8; 32] = [0xA1; 32];

fn with_owner() -> LedgerState {
    let mut state = LedgerState::new();
    let kp = pocket_keypair(&OWNER);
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

fn ctx(supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    Ctx {
        supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn set_copilot(chain: &ChainDomain, seed: [u8; 32], fee: Amount, salt: u8) -> NodeRpcRequest {
    let change = CopilotChange::Set(pocket_keypair(&seed).public_key());
    let s = sign_copilot_register(chain, &OWNER, change, 0, fee, [salt; 16]).unwrap();
    NodeRpcRequest::RegisterCopilot {
        tx_id: s.tx_id,
        owner: s.owner,
        owner_pubkey: s.owner_pubkey,
        copilot: s.change.target(),
        effective_from_unix: s.effective_from_unix,
        fee: s.fee,
        salt: s.salt,
        sig: s.sig,
    }
}

fn write(chain: &ChainDomain, req: &NodeRpcRequest, state: &mut LedgerState, ctx: &Ctx) -> Change {
    let Some(Outcome::Write(change)) = crate::execute(chain, req, state, ctx) else {
        panic!("a valid registration writes");
    };
    for record in change.records.clone() {
        state.apply_in_memory(record, true);
    }
    change
}

fn receipt_message(change: Change) -> String {
    match change.reply.into_response(Hash32::ZERO) {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => message,
        other => panic!("{other:?}"),
    }
}

/// The first co-pilot is in force at once, in one record that takes the fee from the owner;
/// a replacement waits for the longest cancel window.
#[test]
fn a_registration_takes_its_fee_and_a_replacement_waits() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    for floor in [0, 5_000] {
        let ctx = ctx(floor);
        let fee = ctx.min_fee;
        let mut state = with_owner();
        let change = write(
            &chain,
            &set_copilot(&chain, [0xC4; 32], fee, 1),
            &mut state,
            &ctx,
        );
        let split = crate::charge_split(floor, fee);
        assert_eq!(change.fees, vec![split]);
        let [
            WalRecord::UpsertCopilot {
                pocket_updates,
                fee_burned,
                ..
            },
        ] = change.records.as_slice()
        else {
            panic!("one co-pilot record");
        };
        assert_eq!(*fee_burned, split.burned);
        assert_eq!(
            pocket_updates[0].1,
            Amount::from_credits(50).unwrap().checked_sub(fee).unwrap()
        );
        let message = receipt_message(change);
        assert_eq!(message, "your co-pilot is set and in force now");

        let change = write(
            &chain,
            &set_copilot(&chain, [0xD5; 32], fee, 2),
            &mut state,
            &ctx,
        );
        let message = receipt_message(change);
        assert_eq!(
            message,
            format!(
                "recorded: the change takes effect in {} s; until then your co-pilot stays as it is",
                ctx.cancel_window_max_secs
            )
        );
    }
}
