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

//! The HTLC operations as pure functions: what they write, and how a fee splits under each
//! supply rule.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::htlc_offers::{generate_htlc_secret, sign_htlc_lock};
use xcr_contracts::keys::pocket_keypair;
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, EpochId, PocketState};
use xcr_wire::rpc::NodeRpcRequest;

use crate::{Ctx, Outcome, Reply};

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

fn lock_request(fee: Amount) -> NodeRpcRequest {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let recipient = pocket_keypair(&[2; 32]).address();
    let (_, hashlock) = generate_htlc_secret(&[9; 32]);
    let amount = Amount::from_credits(5).unwrap();
    let (sender, sender_pubkey, escrow_id, sig65) = sign_htlc_lock(
        &chain,
        &[1; 32],
        &recipient,
        amount,
        fee,
        &hashlock,
        NOW + 3_600,
        [7; 16],
    );
    NodeRpcRequest::LockHtlc {
        escrow_id,
        sender,
        sender_pubkey,
        recipient,
        amount,
        fee,
        hashlock,
        expiry_unix: NOW + 3_600,
        salt: [7; 16],
        sig65,
    }
}

fn ctx(supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

/// A lock writes one record that debits the sender by amount and fee, burns the fee's burned
/// share and holds the rest; under a supply floor nothing burns and the whole fee waits for
/// the seal.
#[test]
fn lock_splits_its_fee_by_the_supply_rule() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let state = with_pockets(&[[1; 32], [2; 32]]);
    for floor in [0, 5_000] {
        let ctx = ctx(floor);
        let fee = ctx.min_fee;
        let req = lock_request(fee);
        let Outcome::Write(change) = crate::execute(&chain, &req, &state, &ctx).unwrap() else {
            panic!("a valid lock writes");
        };
        let [
            WalRecord::UpsertHtlc {
                pocket_updates,
                fee_burned,
                ..
            },
        ] = change.records.as_slice()
        else {
            panic!("one HTLC record");
        };
        let split = crate::charge_split(floor, fee);
        assert_eq!(*fee_burned, split.burned);
        assert_eq!(change.fees, vec![split]);
        if floor > 0 {
            assert!(fee_burned.is_zero(), "a floor leaves the burn to the seal");
            assert_eq!(split.unburned(), fee);
        }
        assert_eq!(
            pocket_updates[0].1,
            Amount::from_credits(45).unwrap().checked_sub(fee).unwrap()
        );
        assert!(matches!(change.reply, Reply::Receipt { .. }));
    }
}

/// A lock that is refused, or repeated, writes nothing.
#[test]
fn refused_or_repeated_locks_write_nothing() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    // No recipient Pocket.
    let state = with_pockets(&[[1; 32]]);
    let req = lock_request(ctx.min_fee);
    assert!(matches!(
        crate::execute(&chain, &req, &state, &ctx),
        Some(Outcome::Answer(_))
    ));
    // Already locked.
    let mut state = with_pockets(&[[1; 32], [2; 32]]);
    let Some(Outcome::Write(change)) = crate::execute(&chain, &req, &state, &ctx) else {
        panic!("a valid lock writes");
    };
    for record in change.records {
        state.apply_in_memory(record, true);
    }
    assert!(matches!(
        crate::execute(&chain, &req, &state, &ctx),
        Some(Outcome::Answer(_))
    ));
}
