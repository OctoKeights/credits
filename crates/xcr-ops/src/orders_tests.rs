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

//! The order book and token payments as pure functions: one record per operation carrying every
//! order, token and Pocket update, and how the fee splits under each supply rule.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::order_book::{LimitOrder, sign_token_fee_transfer};
use xcr_state::{LedgerState, StoredToken, WalRecord};
use xcr_types::{Amount, EpochId, Hash32, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, Reply};

const NOW: u64 = 1_800_000_000;
const SELLER: [u8; 32] = [1; 32];
const BUYER: [u8; 32] = [2; 32];
const ASSET: Hash32 = Hash32::from_bytes([0xAA; 32]);

fn ctx(supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

/// One hundredth of a credit, in bits.
fn price() -> u64 {
    Amount::from_credits(1).unwrap().bits() / 100
}

/// The seller and the buyer each hold 50 XCR; the seller holds 1,000 units of the token.
fn market() -> LedgerState {
    let mut state = LedgerState::new();
    for seed in [SELLER, BUYER] {
        let kp = pocket_keypair(&seed);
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
    let seller = pocket_keypair(&SELLER).address();
    state.apply_in_memory(
        WalRecord::UpsertToken {
            tx_id: Hash32::from_bytes([0xAB; 32]),
            asset: Some(StoredToken {
                asset_id: ASSET,
                issuer: seller,
                ticker: "TOK".to_owned(),
                total_supply: 1_000,
                decimals: 0,
            }),
            balance_updates: vec![(seller, ASSET, 1_000)],
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    state
}

fn order(seed: &[u8; 32], is_sell: bool, units: u64, fee: Amount, salt: u8) -> NodeRpcRequest {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let o = LimitOrder::sign_new(
        &chain,
        seed,
        ASSET,
        is_sell,
        units,
        price(),
        false,
        fee,
        [salt; 16],
    )
    .unwrap();
    NodeRpcRequest::PlaceOrder {
        order_id: o.order_id,
        maker: o.maker,
        maker_pubkey: o.maker_pubkey,
        asset_id: o.asset_id,
        is_sell_asset: o.is_sell_asset,
        asset_units: o.asset_units,
        price_bits_per_unit: o.price_bits_per_unit,
        immediate_or_cancel: o.immediate_or_cancel,
        fee: o.fee,
        salt: o.salt,
        sig65: o.sig65,
    }
}

fn write(outcome: Option<Outcome>) -> Change {
    match outcome {
        Some(Outcome::Write(change)) => change,
        other => panic!("expected a write, got {other:?}"),
    }
}

/// The amount and message of a change's accepted receipt.
#[allow(irrefutable_let_patterns)]
fn receipt(change: &Change) -> (Amount, String) {
    let Reply::Receipt {
        amount, message, ..
    } = &change.reply
    else {
        panic!("an accepted receipt");
    };
    (*amount, message.clone())
}

fn apply(state: &mut LedgerState, change: Change) {
    for record in change.records {
        state.apply_in_memory(record, true);
    }
}

/// An ask rests on the book, a bid fills part of it: each writes one order-book record, splits
/// its fee by the supply rule and moves tokens and XCR between the two makers.
#[test]
fn orders_match_in_one_record_and_split_their_fee() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let seller = pocket_keypair(&SELLER).address();
    let buyer = pocket_keypair(&BUYER).address();
    for floor in [0, 5_000] {
        let ctx = ctx(floor);
        let fee = ctx.min_fee;
        let mut state = market();

        let ask = order(&SELLER, true, 100, fee, 1);
        let change = write(crate::execute(&chain, &ask, &state, &ctx));
        let split = crate::charge_split(floor, fee);
        assert_eq!(change.fees, vec![split]);
        let [WalRecord::UpsertOrderBook { fee_burned, .. }] = change.records.as_slice() else {
            panic!("one order-book record");
        };
        assert_eq!(*fee_burned, split.burned);
        if floor > 0 {
            assert!(fee_burned.is_zero(), "a floor leaves the burn to the seal");
        }
        apply(&mut state, change);
        assert_eq!(state.asset_balances[&(seller, ASSET)], 900);

        let bid = order(&BUYER, false, 40, fee, 2);
        let change = write(crate::execute(&chain, &bid, &state, &ctx));
        assert_eq!(change.fees, vec![split]);
        let (_, message) = receipt(&change);
        assert!(message.starts_with("bid accepted (matched 40/40 units"));
        apply(&mut state, change);
        let fifty = Amount::from_credits(50).unwrap();
        let cost = Amount::from_bits(40 * price());
        assert_eq!(state.asset_balances[&(buyer, ASSET)], 40);
        assert_eq!(
            state.pockets[&buyer].state.balance,
            fifty.checked_sub(fee).unwrap().checked_sub(cost).unwrap()
        );
        assert_eq!(
            state.pockets[&seller].state.balance,
            fifty.checked_sub(fee).unwrap().checked_add(cost).unwrap()
        );
        let NodeRpcRequest::PlaceOrder { order_id, .. } = ask else {
            unreachable!()
        };
        assert_eq!(state.book_orders[&order_id].remaining_units, 60);

        // Placing the same order again changes nothing.
        assert!(matches!(
            crate::execute(&chain, &bid, &state, &ctx),
            Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: true,
                ..
            }))
        ));
    }
}

/// A token transfer that pays its fee in the token charges exactly the minimum fee, split by
/// the supply rule, and returns the surplus of the sale to the sender; repeating it is refused
/// as already settled.
#[test]
fn token_fee_transfer_charges_the_minimum_fee() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let buyer = pocket_keypair(&BUYER).address();
    for floor in [0, 5_000] {
        let ctx = ctx(floor);
        let mut state = market();
        let bid = order(&BUYER, false, 10, ctx.min_fee, 3);
        let change = write(crate::execute(&chain, &bid, &state, &ctx));
        apply(&mut state, change);

        let (sender, sender_pubkey, xfer_id, sig65) =
            sign_token_fee_transfer(&chain, &SELLER, &ASSET, &buyer, 5, 1, [4; 16]).unwrap();
        let req = NodeRpcRequest::TokenFeeTransfer {
            xfer_id,
            asset_id: ASSET,
            sender,
            sender_pubkey,
            recipient: buyer,
            units: 5,
            fee_token_units: 1,
            salt: [4; 16],
            sig65,
        };
        let change = write(crate::execute(&chain, &req, &state, &ctx));
        assert_eq!(change.fees, vec![crate::charge_split(floor, ctx.min_fee)]);
        let surplus = Amount::from_bits(price() - ctx.min_fee.bits());
        assert_eq!(receipt(&change).0, surplus);
        apply(&mut state, change);
        // The buyer's resting bid took 1 unit, the transfer delivered 5.
        assert_eq!(state.asset_balances[&(buyer, ASSET)], 6);
        assert_eq!(state.asset_balances[&(sender, ASSET)], 994);

        let Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        })) = crate::execute(&chain, &req, &state, &ctx)
        else {
            panic!("a repeat answers");
        };
        assert!(!accepted);
        assert_eq!(message, "fee-in-token transfer already settled");
    }
}
