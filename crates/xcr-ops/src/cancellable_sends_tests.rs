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

//! The cancellable send operations as pure functions: a create splits its fee by the supply
//! rule, a co-pilot's cancel writes the cancelled send and then the id the co-pilot signed,
//! and two sends to one recipient that fall due at one seal credit it both amounts.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::cancel_copilot::{CopilotChange, sign_copilot_cancel, sign_copilot_register};
use xcr_contracts::cancellable_sends::sign_cancellable_send;
use xcr_contracts::keys::pocket_keypair;
use xcr_state::{CANCELLABLE_CANCELLED, CANCELLABLE_SETTLED, LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, Hash32, PocketState};
use xcr_wire::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome};

const NOW: u64 = 1_900_000_000;
const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB0; 32];
const CAROL: [u8; 32] = [0xC4; 32];

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_pockets() -> LedgerState {
    let mut state = LedgerState::new();
    for seed in [ALICE, BOB, CAROL] {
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
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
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

fn send(
    chain: &ChainDomain,
    amount: Amount,
    fee: Amount,
    window: u64,
    salt: u8,
) -> (Hash32, NodeRpcRequest) {
    let s = sign_cancellable_send(
        chain,
        &ALICE,
        &pocket_keypair(&BOB).address(),
        amount,
        NOW + window,
        fee,
        [salt; 16],
    )
    .unwrap();
    (
        s.send_id,
        NodeRpcRequest::CreateCancellableSend {
            send_id: s.send_id,
            sender: s.sender,
            sender_pubkey: s.sender_pubkey,
            recipient: s.recipient,
            amount: s.amount,
            cancel_until_unix: s.cancel_until_unix,
            fee: s.fee,
            salt: s.salt,
            sig: s.sig,
        },
    )
}

/// A create writes one record whose fee splits by the supply rule; Carol, Alice's co-pilot at
/// that seal, then cancels it: the send ends cancelled with the amount back with Alice, and the
/// id Carol signed is spent by a second record.
#[test]
fn a_copilot_cancel_refunds_the_sender_and_spends_its_id() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let alice = pocket_keypair(&ALICE).address();
    for floor in [0, 5_000] {
        let ctx = ctx(floor, NOW);
        let fee = ctx.min_fee;
        let mut state = with_pockets();
        let reg = sign_copilot_register(
            &chain,
            &ALICE,
            CopilotChange::Set(pocket_keypair(&CAROL).public_key()),
            0,
            fee,
            [1; 16],
        )
        .unwrap();
        let reg = NodeRpcRequest::RegisterCopilot {
            tx_id: reg.tx_id,
            owner: reg.owner,
            owner_pubkey: reg.owner_pubkey,
            copilot: reg.change.target(),
            effective_from_unix: reg.effective_from_unix,
            fee: reg.fee,
            salt: reg.salt,
            sig: reg.sig,
        };
        write(&chain, &reg, &mut state, &ctx);
        let window = ctx.cancel_window.min_secs;
        let (id, create) = send(&chain, xcr(5), fee, window, 2);
        let change = write(&chain, &create, &mut state, &ctx);
        let split = crate::charge_split(floor, fee);
        assert_eq!(change.fees, vec![split]);
        let [
            WalRecord::UpsertCancellableSend {
                send, fee_burned, ..
            },
        ] = change.records.as_slice()
        else {
            panic!("one send record");
        };
        assert_eq!(*fee_burned, split.burned);
        assert_eq!(
            send.copilot_at_creation,
            Some(pocket_keypair(&CAROL).public_key())
        );
        let before = state.pockets[&alice].state.balance;

        let (copilot_pubkey, signed_id, sig) = sign_copilot_cancel(&chain, &CAROL, &id, &alice);
        let cancel = NodeRpcRequest::CopilotCancelSend {
            send_id: id,
            sender: alice,
            copilot_pubkey,
            sig,
        };
        let change = write(&chain, &cancel, &mut state, &ctx);
        assert!(change.fees.is_empty());
        let [
            WalRecord::UpsertCancellableSend {
                send,
                pocket_updates,
                ..
            },
            WalRecord::RecordSpentNullifiers { nullifiers },
        ] = change.records.as_slice()
        else {
            panic!("the cancelled send, then the co-pilot's id");
        };
        assert_eq!(send.status, CANCELLABLE_CANCELLED);
        assert_eq!(
            pocket_updates,
            &vec![(alice, before.checked_add(xcr(5)).unwrap())]
        );
        assert_eq!(nullifiers, &vec![signed_id]);
    }
}

/// Two sends to Bob that fall due at one seal: the second record's credit includes the first.
#[test]
fn two_sends_due_at_one_seal_credit_the_recipient_twice() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let bob = pocket_keypair(&BOB).address();
    let ctx = ctx(0, NOW);
    let mut state = with_pockets();
    let window = ctx.cancel_window.min_secs;
    for (amount, salt) in [(xcr(3), 1), (xcr(4), 2)] {
        write(
            &chain,
            &send(&chain, amount, ctx.min_fee, window, salt).1,
            &mut state,
            &ctx,
        );
    }
    let due = NOW + window + ctx.cancel_window.settle_grace_secs;
    let records =
        crate::cancellable_sends::settle_due(&state, ctx.cancel_window.settle_grace_secs, due);
    let credits: Vec<_> = records
        .iter()
        .map(|r| match r {
            WalRecord::UpsertCancellableSend {
                send,
                pocket_updates,
                ..
            } => {
                assert_eq!(send.status, CANCELLABLE_SETTLED);
                pocket_updates[0]
            }
            other => panic!("{other:?}"),
        })
        .collect();
    // The sends settle in id order; whichever comes first, the second builds on it.
    let totals: Vec<_> = credits.iter().map(|(_, b)| *b).collect();
    assert_eq!(totals.len(), 2);
    assert!(totals[0] == xcr(53) || totals[0] == xcr(54));
    assert_eq!(totals[1], xcr(57));
    assert!(credits.iter().all(|(a, _)| *a == bob));
    for record in records {
        state.apply_in_memory(record, true);
    }
    assert_eq!(state.pockets[&bob].state.balance, xcr(57));
    assert!(
        crate::cancellable_sends::settle_due(&state, ctx.cancel_window.settle_grace_secs, due)
            .is_empty()
    );
}
