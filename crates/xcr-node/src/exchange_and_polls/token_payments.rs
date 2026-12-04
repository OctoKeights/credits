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

//! Payments that convert on the way, and transfers that pay their fee in a token.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_converting_payment(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::ConvertingPayment {
        tx_id,
        payer,
        payer_pubkey,
        recipient,
        in_asset_id,
        max_in_units,
        out_asset_id,
        min_out_amount_or_units,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(tx_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: *tx_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "bridged payment already settled".to_owned(),
                },
                false,
            ));
        }
        let expected = converting_payment_digest(
            chain,
            payer,
            recipient,
            in_asset_id,
            *max_in_units,
            out_asset_id.as_ref(),
            *min_out_amount_or_units,
            *fee,
            salt,
        );
        if expected != *tx_id
            || !verify_bundle_or_lane_sig(payer_pubkey, payer, tx_id, sig65)
            || *fee < min_fee
            || !ledger.pockets.contains_key(recipient)
        {
            return Ok((reject(ledger, *tx_id, "invalid bridged payment"), false));
        }

        let mut stage = StagedLedger::new(ledger);
        if let Err(e) = stage.debit_xcr(payer, *fee) {
            return Ok((reject(ledger, *tx_id, e), false));
        }
        if let Err(e) = stage.debit_asset(payer, in_asset_id, *max_in_units) {
            return Ok((reject(ledger, *tx_id, e), false));
        }
        let (sold, bridge_xcr_bits) = match stage.sell_into_bids(in_asset_id, *max_in_units, 1) {
            Ok(v) => v,
            Err(e) => return Ok((reject(ledger, *tx_id, e), false)),
        };
        if sold < *max_in_units {
            stage.credit_asset(payer, in_asset_id, *max_in_units - sold);
        }

        let settled_amt: Amount;
        let msg: String;
        if let Some(target_aid) = out_asset_id {
            let (bought, spent_bits) =
                match stage.buy_from_asks(target_aid, u64::MAX / 2, u64::MAX, bridge_xcr_bits) {
                    Ok(v) => v,
                    Err(e) => return Ok((reject(ledger, *tx_id, e), false)),
                };
            if bought < *min_out_amount_or_units {
                return Ok((
                    reject(
                        ledger,
                        *tx_id,
                        "insufficient orderbook liquidity for bridged min_out units",
                    ),
                    false,
                ));
            }
            stage.credit_asset(recipient, target_aid, bought);
            let _ = stage.credit_xcr(payer, Amount::from_bits(bridge_xcr_bits - spent_bits));
            settled_amt = Amount::ZERO;
            msg = format!("converting payment settled ({sold} in -> XCR -> {bought} out)");
        } else {
            if bridge_xcr_bits < *min_out_amount_or_units {
                return Ok((
                    reject(
                        ledger,
                        *tx_id,
                        "insufficient Bid liquidity for min XCR delivery",
                    ),
                    false,
                ));
            }
            let deliver = Amount::from_bits(*min_out_amount_or_units);
            if let Err(e) = ledger.check_deposit_filter_allowed(payer, recipient, deliver) {
                return Ok((reject(ledger, *tx_id, e), false));
            }
            let _ = stage.credit_xcr(recipient, deliver);
            let _ = stage.credit_xcr(
                payer,
                Amount::from_bits(bridge_xcr_bits - *min_out_amount_or_units),
            );
            settled_amt = deliver;
            msg = format!(
                "auto-bridged token->XCR payment delivered {} to recipient",
                deliver.format_symbolic()
            );
        }

        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
        ledger.append_nosync(WalRecord::UpsertOrderBook {
            tx_id: *tx_id,
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *tx_id,
                amount: settled_amt,
                new_state_root: ledger.state_merkle_root(),
                message: msg,
            },
            true,
        ))
    }
}

pub(super) fn handle_token_fee_transfer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::TokenFeeTransfer {
        xfer_id,
        asset_id,
        sender,
        sender_pubkey,
        recipient,
        units,
        fee_token_units,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(xfer_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: *xfer_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "fee-in-token transfer already settled".to_owned(),
                },
                false,
            ));
        }
        let expected = token_fee_transfer_digest(
            chain,
            asset_id,
            sender,
            recipient,
            *units,
            *fee_token_units,
            salt,
        );
        let Some(total_asset_debit) = units.checked_add(*fee_token_units) else {
            return Ok((reject(ledger, *xfer_id, "asset units overflow"), false));
        };
        if expected != *xfer_id
            || !verify_bundle_or_lane_sig(sender_pubkey, sender, xfer_id, sig65)
            || *units == 0
            || *fee_token_units == 0
            || !ledger.pockets.contains_key(sender)
            || !ledger.pockets.contains_key(recipient)
        {
            return Ok((
                reject(ledger, *xfer_id, "invalid fee-in-token transfer"),
                false,
            ));
        }

        let mut stage = StagedLedger::new(ledger);
        if let Err(e) = stage.debit_asset(sender, asset_id, total_asset_debit) {
            return Ok((reject(ledger, *xfer_id, e), false));
        }
        let (sold_fee_units, fee_xcr_bits) =
            match stage.sell_into_bids(asset_id, *fee_token_units, 1) {
                Ok(v) => v,
                Err(e) => return Ok((reject(ledger, *xfer_id, e), false)),
            };
        if fee_xcr_bits < min_fee.bits() {
            return Ok((
                reject(
                    ledger,
                    *xfer_id,
                    "token fee offered does not cover 0.0005 XCR at the order book's bids",
                ),
                false,
            ));
        }
        if sold_fee_units < *fee_token_units {
            stage.credit_asset(sender, asset_id, *fee_token_units - sold_fee_units);
        }
        stage.credit_asset(recipient, asset_id, *units);
        let surplus_xcr = Amount::from_bits(fee_xcr_bits - min_fee.bits());
        let _ = stage.credit_xcr(sender, surplus_xcr);

        let fs = crate::charge_split(ctx.supply_floor_bps, min_fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
        ledger.append_nosync(WalRecord::UpsertOrderBook {
            tx_id: *xfer_id,
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *xfer_id,
                amount: surplus_xcr,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "token transfer settled ({units} sent; {sold_fee_units} units paid the 0.0005 XCR fee)"
                ),
            },
            true,
        ))
    }
}
