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

//! The order book: place and cancel a limit order, and read the open orders.

use xcr_contracts::lanes_and_bundles::verify_bundle_or_lane_sig_in;
use xcr_contracts::order_book::{LimitOrder, order_cancel_digest};
use xcr_state::{LedgerState, StoredOrder, WalRecord};
use xcr_types::{Amount, ChainDomain};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::staged_ledger::StagedLedger;
use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// `PlaceOrder`: matches a signed limit order against the book and rests what is left (unless
/// it is immediate-or-cancel). One `UpsertOrderBook` record carries every order, token and
/// Pocket update and the fee.
pub fn place(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::PlaceOrder {
        order_id,
        maker,
        maker_pubkey,
        asset_id,
        is_sell_asset,
        asset_units,
        price_bits_per_unit,
        immediate_or_cancel,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(order_id) || state.book_orders.contains_key(order_id) {
        return unchanged(state, *order_id, Amount::ZERO, "order already recorded");
    }
    let ord = LimitOrder {
        order_id: *order_id,
        maker: *maker,
        maker_pubkey: *maker_pubkey,
        asset_id: *asset_id,
        is_sell_asset: *is_sell_asset,
        asset_units: *asset_units,
        price_bits_per_unit: *price_bits_per_unit,
        immediate_or_cancel: *immediate_or_cancel,
        fee: *fee,
        salt: *salt,
        sig65: sig65.clone(),
    };
    if !ord.verify_in(state, chain) || *fee < ctx.min_fee || !state.tokens.contains_key(asset_id) {
        return reject(state, *order_id, "invalid LimitOrder or unknown asset");
    }
    let mut stage = StagedLedger::new(state);
    if let Err(e) = stage.debit_xcr(maker, *fee) {
        return reject(state, *order_id, e);
    }

    let summary_msg = if *is_sell_asset {
        if let Err(e) = stage.debit_asset(maker, asset_id, *asset_units) {
            return reject(state, *order_id, e);
        }
        let (sold, xcr_bits) =
            match stage.sell_into_bids(asset_id, *asset_units, *price_bits_per_unit) {
                Ok(v) => v,
                Err(e) => return reject(state, *order_id, e),
            };
        if let Err(e) = stage.credit_xcr(maker, Amount::from_bits(xcr_bits)) {
            return reject(state, *order_id, e);
        }
        let rem = asset_units - sold;
        if rem > 0 {
            if *immediate_or_cancel {
                stage.credit_asset(maker, asset_id, rem);
            } else {
                let seq = stage.next_seq;
                stage.next_seq += 1;
                stage.orders.insert(
                    *order_id,
                    StoredOrder {
                        order_id: *order_id,
                        seq_priority: seq,
                        maker: *maker,
                        asset_id: *asset_id,
                        is_sell_asset: true,
                        remaining_units: rem,
                        price_bits_per_unit: *price_bits_per_unit,
                        escrowed_xcr: Amount::ZERO,
                        closed: false,
                    },
                );
            }
        }
        format!(
            "ask accepted (matched {sold}/{asset_units} units -> {})",
            Amount::from_bits(xcr_bits).format_symbolic()
        )
    } else {
        let Some(max_quote_bits) =
            LimitOrder::checked_quote_bits(*asset_units, *price_bits_per_unit)
        else {
            return reject(state, *order_id, "order quote overflow");
        };
        if let Err(e) = stage.debit_xcr(maker, Amount::from_bits(max_quote_bits)) {
            return reject(state, *order_id, e);
        }
        let (bought, spent_bits) =
            match stage.buy_from_asks(asset_id, *asset_units, *price_bits_per_unit, max_quote_bits)
            {
                Ok(v) => v,
                Err(e) => return reject(state, *order_id, e),
            };
        stage.credit_asset(maker, asset_id, bought);
        let rem_units = asset_units - bought;
        let rem_escrow_bits = if *immediate_or_cancel {
            0
        } else {
            rem_units * (*price_bits_per_unit)
        };
        let refund_bits = max_quote_bits - spent_bits - rem_escrow_bits;
        let _ = stage.credit_xcr(maker, Amount::from_bits(refund_bits));
        if rem_units > 0 && !*immediate_or_cancel {
            let seq = stage.next_seq;
            stage.next_seq += 1;
            stage.orders.insert(
                *order_id,
                StoredOrder {
                    order_id: *order_id,
                    seq_priority: seq,
                    maker: *maker,
                    asset_id: *asset_id,
                    is_sell_asset: false,
                    remaining_units: rem_units,
                    price_bits_per_unit: *price_bits_per_unit,
                    escrowed_xcr: Amount::from_bits(rem_escrow_bits),
                    closed: false,
                },
            );
        }
        format!(
            "bid accepted (matched {bought}/{asset_units} units, escrowed {})",
            Amount::from_bits(rem_escrow_bits).format_symbolic()
        )
    };

    let fs = charge_split(ctx.supply_floor_bps, *fee);
    let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
    Change::receipt(
        vec![WalRecord::UpsertOrderBook {
            tx_id: *order_id,
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: fs.burned,
        }],
        Some(fs),
        *order_id,
        Amount::ZERO,
        summary_msg,
    )
}

/// `CancelOrder`: closes the maker's resting order and refunds what it still holds in escrow.
/// It pays no fee.
pub fn cancel(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::CancelOrder {
        order_id,
        maker,
        maker_pubkey,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let Some(existing) = state.book_orders.get(order_id).cloned() else {
        return reject(state, *order_id, "order not found");
    };
    if existing.closed {
        return unchanged(state, *order_id, Amount::ZERO, "order already closed");
    }
    let digest = order_cancel_digest(chain, maker, order_id);
    if existing.maker != *maker
        || !verify_bundle_or_lane_sig_in(state, maker_pubkey, maker, &digest, sig65)
    {
        return reject(state, *order_id, "invalid cancel signature");
    }
    let mut stage = StagedLedger::new(state);
    if existing.is_sell_asset {
        stage.credit_asset(maker, &existing.asset_id, existing.remaining_units);
    } else {
        let _ = stage.credit_xcr(maker, existing.escrowed_xcr);
    }
    let mut closed_ord = existing;
    closed_ord.closed = true;
    closed_ord.remaining_units = 0;
    closed_ord.escrowed_xcr = Amount::ZERO;
    stage.orders.insert(*order_id, closed_ord);
    let cancel_tx = xcr_crypto::domain_hash("XCR.ORDER_BOOK.CANCEL_TX.V1", &[order_id.as_bytes()]);
    let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
    Change::receipt(
        vec![WalRecord::UpsertOrderBook {
            tx_id: cancel_tx,
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: Amount::ZERO,
        }],
        None,
        *order_id,
        Amount::ZERO,
        "resting order cancelled and escrow refunded in 1-RTT",
    )
}

/// `GetOrderBook`: up to 32 open orders, of one asset or of all.
pub fn book(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetOrderBook { asset_id } = req else {
        unreachable!("dispatched by request type")
    };
    let orders = state
        .book_orders
        .values()
        .filter(|o| !o.closed && o.remaining_units > 0 && asset_id.is_none_or(|a| o.asset_id == a))
        .take(32)
        .map(|o| {
            (
                o.order_id,
                o.maker,
                o.asset_id,
                o.is_sell_asset,
                o.remaining_units,
                o.price_bits_per_unit,
                o.escrowed_xcr,
            )
        })
        .collect();
    Outcome::Answer(NodeRpcResponse::OrderBookSnapshot { orders })
}
