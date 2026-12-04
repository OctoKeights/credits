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

//! The order book: place and cancel.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_place_order(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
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
    {
        if ledger.spent_nullifiers.contains(order_id) || ledger.book_orders.contains_key(order_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *order_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "order already recorded".to_owned(),
                },
                false,
            ));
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
        if !ord.verify(chain) || *fee < min_fee || !ledger.tokens.contains_key(asset_id) {
            return Ok((
                reject(ledger, *order_id, "invalid LimitOrder or unknown asset"),
                false,
            ));
        }
        let mut stage = StagedLedger::new(ledger);
        if let Err(e) = stage.debit_xcr(maker, *fee) {
            return Ok((reject(ledger, *order_id, e), false));
        }

        let summary_msg = if *is_sell_asset {
            if let Err(e) = stage.debit_asset(maker, asset_id, *asset_units) {
                return Ok((reject(ledger, *order_id, e), false));
            }
            let (sold, xcr_bits) =
                match stage.sell_into_bids(asset_id, *asset_units, *price_bits_per_unit) {
                    Ok(v) => v,
                    Err(e) => return Ok((reject(ledger, *order_id, e), false)),
                };
            if let Err(e) = stage.credit_xcr(maker, Amount::from_bits(xcr_bits)) {
                return Ok((reject(ledger, *order_id, e), false));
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
                return Ok((reject(ledger, *order_id, "order quote overflow"), false));
            };
            if let Err(e) = stage.debit_xcr(maker, Amount::from_bits(max_quote_bits)) {
                return Ok((reject(ledger, *order_id, e), false));
            }
            let (bought, spent_bits) = match stage.buy_from_asks(
                asset_id,
                *asset_units,
                *price_bits_per_unit,
                max_quote_bits,
            ) {
                Ok(v) => v,
                Err(e) => return Ok((reject(ledger, *order_id, e), false)),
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

        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
        ledger.append_nosync(WalRecord::UpsertOrderBook {
            tx_id: *order_id,
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *order_id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: summary_msg,
            },
            true,
        ))
    }
}

pub(super) fn handle_cancel_order(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::CancelOrder {
        order_id,
        maker,
        maker_pubkey,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(existing) = ledger.book_orders.get(order_id).cloned() else {
            return Ok((reject(ledger, *order_id, "order not found"), false));
        };
        if existing.closed {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *order_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "order already closed".to_owned(),
                },
                false,
            ));
        }
        let digest = order_cancel_digest(chain, maker, order_id);
        if existing.maker != *maker
            || !verify_bundle_or_lane_sig(maker_pubkey, maker, &digest, sig65)
        {
            return Ok((reject(ledger, *order_id, "invalid cancel signature"), false));
        }
        let mut stage = StagedLedger::new(ledger);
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
        let cancel_tx =
            xcr_crypto::domain_hash("XCR.ORDER_BOOK.CANCEL_TX.V1", &[order_id.as_bytes()]);
        let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
        ledger.append_nosync(WalRecord::UpsertOrderBook {
            tx_id: cancel_tx,
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: Amount::ZERO,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *order_id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: "resting order cancelled and escrow refunded in 1-RTT".to_owned(),
            },
            true,
        ))
    }
}
