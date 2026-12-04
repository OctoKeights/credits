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

//! The payment channel operations as pure functions: an open writes the channel and then its
//! opened marker, a partial close keeps the rest in the channel, and a close after expiry
//! returns the rest to the payer.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::paychan::{PayChanVoucher, sign_paychan_open};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, Hash32, PocketState};
use xcr_wire::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome};

const NOW: u64 = 1_800_000_000;
const PAYER: [u8; 32] = [1; 32];
const PAYEE: [u8; 32] = [2; 32];

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_pockets() -> LedgerState {
    let mut state = LedgerState::new();
    for seed in [PAYER, PAYEE] {
        let kp = pocket_keypair(&seed);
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

fn ctx(supply_floor_bps: u16, now_unix: u64) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), now_unix)
    }
}

fn write(chain: &ChainDomain, req: &NodeRpcRequest, state: &mut LedgerState, ctx: &Ctx) -> Change {
    let Some(Outcome::Write(change)) = crate::execute(chain, req, state, ctx) else {
        panic!("a valid request writes");
    };
    for record in change.records.clone() {
        state.apply_in_memory(record, true);
    }
    change
}

fn open(chain: &ChainDomain, fee: Amount) -> (Hash32, NodeRpcRequest) {
    let payee = pocket_keypair(&PAYEE).address();
    let (payer, payer_pubkey, channel_id, sig65) =
        sign_paychan_open(chain, &PAYER, &payee, xcr(10), fee, NOW + 3_600, [5; 16]);
    (
        channel_id,
        NodeRpcRequest::OpenPayChannel {
            channel_id,
            payer,
            payer_pubkey,
            payee,
            deposit: xcr(10),
            fee,
            expiry_unix: NOW + 3_600,
            salt: [5; 16],
            sig65,
        },
    )
}

fn close(chain: &ChainDomain, channel_id: Hash32, total: Amount) -> NodeRpcRequest {
    let v = PayChanVoucher::sign_tick(chain, &PAYER, channel_id, total);
    NodeRpcRequest::ClosePayChannel {
        channel_id,
        cumulative_amount: v.cumulative_amount,
        voucher_sig65: v.signature_65,
    }
}

/// An open writes the channel, then its opened marker, with the fee split by the supply rule.
#[test]
fn an_open_writes_the_channel_and_its_marker() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    for floor in [0, 5_000] {
        let ctx = ctx(floor, NOW);
        let mut state = with_pockets();
        let (channel_id, req) = open(&chain, ctx.min_fee);
        let change = write(&chain, &req, &mut state, &ctx);
        let split = crate::charge_split(floor, ctx.min_fee);
        assert_eq!(change.fees, vec![split]);
        let [
            WalRecord::UpsertPayChan { fee_burned, .. },
            WalRecord::RecordSpentNullifiers { nullifiers },
        ] = change.records.as_slice()
        else {
            panic!("the channel, then its marker");
        };
        assert_eq!(*fee_burned, split.burned);
        assert_eq!(nullifiers, &vec![crate::opened_marker(&channel_id)]);
    }
}

/// Before expiry a voucher for part of the deposit pays the payee that part and keeps the
/// rest in the channel; after expiry the next voucher closes it and refunds the payer.
#[test]
fn a_partial_close_keeps_the_rest_until_expiry() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let payer = pocket_keypair(&PAYER).address();
    let payee = pocket_keypair(&PAYEE).address();
    let mut state = with_pockets();
    let ctx_now = ctx(0, NOW);
    let (channel_id, req) = open(&chain, ctx_now.min_fee);
    write(&chain, &req, &mut state, &ctx_now);
    let payer_after_open = state.pockets[&payer].state.balance;

    let change = write(
        &chain,
        &close(&chain, channel_id, xcr(3)),
        &mut state,
        &ctx_now,
    );
    assert!(change.fees.is_empty());
    let [
        WalRecord::UpsertPayChan {
            channel,
            pocket_updates,
            ..
        },
    ] = change.records.as_slice()
    else {
        panic!("one channel record");
    };
    assert!(!channel.closed);
    assert_eq!(channel.deposit, xcr(7));
    assert_eq!(pocket_updates, &vec![(payee, xcr(53))]);

    let later = ctx(0, NOW + 3_600);
    let change = write(
        &chain,
        &close(&chain, channel_id, xcr(4)),
        &mut state,
        &later,
    );
    let [
        WalRecord::UpsertPayChan {
            channel,
            pocket_updates,
            ..
        },
    ] = change.records.as_slice()
    else {
        panic!("one channel record");
    };
    assert!(channel.closed);
    assert_eq!(channel.deposit, Amount::ZERO);
    assert_eq!(
        pocket_updates,
        &vec![
            (payee, xcr(54)),
            (payer, payer_after_open.checked_add(xcr(6)).unwrap())
        ]
    );
}
