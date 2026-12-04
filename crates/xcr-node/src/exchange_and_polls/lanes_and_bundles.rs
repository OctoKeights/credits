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

//! Parallel lane payments and bundles of operations that apply together or not at all.

use super::*;
use xcr_types::ChainDomain;

/// The fields of a lane payment, whichever way it was signed.
struct LanePay<'a> {
    tx_id: &'a Hash32,
    sender: &'a Address,
    sender_pubkey: &'a xcr_crypto::PublicKey,
    recipient: &'a Address,
    lane_id: u32,
    lane_seq: u64,
    amount: Amount,
    fee: Amount,
    /// The earliest seal time of a payment signed the second way; `None` for the first way.
    not_before_unix: Option<u64>,
    sig65: &'a [u8],
}

pub(super) fn handle_parallel_lane_pay(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let pay = match req {
        NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq,
            amount,
            fee,
            sig65,
        } => LanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id: *lane_id,
            lane_seq: *lane_seq,
            amount: *amount,
            fee: *fee,
            not_before_unix: None,
            sig65,
        },
        NodeRpcRequest::ParallelLanePayV2 {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq,
            amount,
            fee,
            not_before_unix,
            sig65,
        } => LanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id: *lane_id,
            lane_seq: *lane_seq,
            amount: *amount,
            fee: *fee,
            not_before_unix: Some(*not_before_unix),
            sig65,
        },
        _ => unreachable!("dispatched by request type"),
    };
    settle_lane_pay(chain, &pay, ledger, unsettled_fee_bits, ctx)
}

fn settle_lane_pay(
    chain: &ChainDomain,
    pay: &LanePay<'_>,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        min_fee, now_unix, ..
    } = *ctx;
    let LanePay {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq,
        amount,
        fee,
        not_before_unix,
        sig65,
    } = *pay;
    if ledger.spent_nullifiers.contains(tx_id) {
        return Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                contract_id: *tx_id,
                amount,
                new_state_root: ledger.state_merkle_root(),
                message: "parallel lane payment already settled".to_owned(),
            },
            false,
        ));
    }
    let expected_seq = ledger
        .lane_nonces
        .get(&(*sender, lane_id))
        .copied()
        .unwrap_or(0);
    // The two ways of signing have different domains, so a signature for one is never a
    // signature for the other.
    let expected_id = match not_before_unix {
        None => parallel_lane_pay_digest(chain, sender, recipient, lane_id, lane_seq, amount, fee),
        Some(not_before) => parallel_lane_pay_v2_digest(
            chain, sender, recipient, lane_id, lane_seq, amount, fee, not_before,
        ),
    };
    let signed_ok = lane_id != 0
        && lane_id <= MAX_LANE_ID
        && expected_id == *tx_id
        && !amount.is_zero()
        && fee >= min_fee
        && verify_bundle_or_lane_sig(sender_pubkey, sender, tx_id, sig65);
    // A payment that is too early is told so, whatever the lane's number is now. Nothing is
    // written, so its id is not spent and the same payment can be sent again later. The time
    // is the seal's, never this node's clock.
    if signed_ok
        && let Some(not_before) = not_before_unix
        && let Err(e) = check_lane_pay_not_before(not_before, now_unix)
    {
        return Ok((reject(ledger, *tx_id, &e.to_string()), false));
    }
    if !signed_ok || lane_seq != expected_seq {
        return Ok((
            reject(
                ledger,
                *tx_id,
                "invalid parallel 2D lane sequence or signature",
            ),
            false,
        ));
    }
    let Some(next_seq) = next_lane_seq(expected_seq) else {
        return Ok((
            reject(
                ledger,
                *tx_id,
                "this payment lane has no sequence numbers left",
            ),
            false,
        ));
    };
    if let Err(e) = ledger.check_deposit_filter_allowed(sender, recipient, amount) {
        return Ok((reject(ledger, *tx_id, e), false));
    }
    let mut stage = StagedLedger::new(ledger);
    let Some(tot) = amount.checked_add(fee) else {
        return Ok((reject(ledger, *tx_id, "overflow"), false));
    };
    if let Err(e) = stage.debit_xcr(sender, tot) {
        return Ok((reject(ledger, *tx_id, e), false));
    }
    if let Err(e) = stage.credit_xcr(recipient, amount) {
        return Ok((reject(ledger, *tx_id, e), false));
    }
    let fs = crate::charge_split(ctx.supply_floor_bps, fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &fs);
    let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
    ledger.append_nosync(WalRecord::UpsertLaneOrBundle {
        tx_id: *tx_id,
        lane_update: Some((*sender, lane_id, next_seq)),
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
            amount,
            new_state_root: ledger.state_merkle_root(),
            message: format!(
                "parallel ticket lane #{lane_id} (seq {lane_seq}) settled {}",
                amount.format_symbolic()
            ),
        },
        true,
    ))
}

/// The owner moves a lane forward without paying anyone: every payment already signed on the
/// lane with a lower sequence number can then never be made. One record lowers the owner's
/// Pocket by the fee, stores the lane's new number and spends the operation's id.
pub(super) fn handle_lane_advance(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::LaneAdvance {
        tx_id,
        sender,
        sender_pubkey,
        lane_id,
        new_seq,
        fee,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if ledger.spent_nullifiers.contains(tx_id) {
        return Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                contract_id: *tx_id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: "this payment lane was already moved forward by this request".to_owned(),
            },
            false,
        ));
    }
    if lane_advance_digest(chain, sender, *lane_id, *new_seq, *fee) != *tx_id
        || !verify_bundle_or_lane_sig(sender_pubkey, sender, tx_id, sig65)
    {
        return Ok((
            reject(ledger, *tx_id, "invalid lane advance signature"),
            false,
        ));
    }
    if *fee < min_fee {
        return Ok((
            reject(ledger, *tx_id, "the fee is below the network minimum"),
            false,
        ));
    }
    let current_seq = ledger
        .lane_nonces
        .get(&(*sender, *lane_id))
        .copied()
        .unwrap_or(0);
    if let Err(e) = check_lane_advance(*lane_id, current_seq, *new_seq) {
        return Ok((reject(ledger, *tx_id, &e.to_string()), false));
    }
    let mut stage = StagedLedger::new(ledger);
    if let Err(e) = stage.debit_xcr(sender, *fee) {
        return Ok((reject(ledger, *tx_id, e), false));
    }
    let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &fs);
    let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
    ledger.append_nosync(WalRecord::UpsertLaneOrBundle {
        tx_id: *tx_id,
        lane_update: Some((*sender, *lane_id, *new_seq)),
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
            amount: Amount::ZERO,
            new_state_root: ledger.state_merkle_root(),
            message: format!(
                "payment lane #{lane_id} moved forward from {current_seq} to {new_seq}: every \
                 payment signed on it below {new_seq} is cancelled"
            ),
        },
        true,
    ))
}

pub(super) fn handle_execute_bundle(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::ExecuteBundle {
        batch_id,
        sender,
        sender_pubkey,
        ops_bytes,
        max_xcr_debit,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(batch_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: *batch_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "Bundle already finalized".to_owned(),
                },
                false,
            ));
        }
        let Some(ops) = decode_bundle_ops(ops_bytes) else {
            return Ok((reject(ledger, *batch_id, "malformed Bundle ops"), false));
        };
        let expected = bundle_digest(chain, sender, ops_bytes, *max_xcr_debit, *fee, salt);
        if expected != *batch_id
            || *fee < min_fee
            || !verify_bundle_or_lane_sig(sender_pubkey, sender, batch_id, sig65)
        {
            return Ok((reject(ledger, *batch_id, "invalid Bundle signature"), false));
        }

        let mut stage = StagedLedger::new(ledger);
        let Some(initial_bal) = stage.pocket_bal(sender) else {
            return Ok((reject(ledger, *batch_id, "sender Pocket not found"), false));
        };
        if let Err(e) = stage.debit_xcr(sender, *fee) {
            return Ok((reject(ledger, *batch_id, e), false));
        }

        for op in &ops {
            match op {
                BundleOp::TransferXcr { to, amount } => {
                    if amount.is_zero() || !stage.pocket_exists(to) {
                        return Ok((
                            reject(ledger, *batch_id, "reverted: invalid TransferXcr op"),
                            false,
                        ));
                    }
                    if let Err(e) = ledger.check_deposit_filter_allowed(sender, to, *amount) {
                        return Ok((reject(ledger, *batch_id, e), false));
                    }
                    if let Err(e) = stage.debit_xcr(sender, *amount) {
                        return Ok((reject(ledger, *batch_id, e), false));
                    }
                    if let Err(e) = stage.credit_xcr(to, *amount) {
                        return Ok((reject(ledger, *batch_id, e), false));
                    }
                }
                BundleOp::TransferAsset {
                    asset_id,
                    to,
                    units,
                } => {
                    if *units == 0 || !stage.pocket_exists(to) {
                        return Ok((
                            reject(ledger, *batch_id, "reverted: invalid TransferAsset op"),
                            false,
                        ));
                    }
                    if let Err(e) = stage.debit_asset(sender, asset_id, *units) {
                        return Ok((reject(ledger, *batch_id, e), false));
                    }
                    stage.credit_asset(to, asset_id, *units);
                }
                BundleOp::BuyToken {
                    asset_id,
                    units,
                    max_price_bits,
                } => {
                    let Some(budget) = LimitOrder::checked_quote_bits(*units, *max_price_bits)
                    else {
                        return Ok((reject(ledger, *batch_id, "reverted: quote overflow"), false));
                    };
                    if let Err(e) = stage.debit_xcr(sender, Amount::from_bits(budget)) {
                        return Ok((reject(ledger, *batch_id, e), false));
                    }
                    let (bought, spent) =
                        match stage.buy_from_asks(asset_id, *units, *max_price_bits, budget) {
                            Ok(v) => v,
                            Err(e) => return Ok((reject(ledger, *batch_id, e), false)),
                        };
                    if bought < *units {
                        return Ok((
                            reject(
                                ledger,
                                *batch_id,
                                "reverted: insufficient ask liquidity for exact bundle buy",
                            ),
                            false,
                        ));
                    }
                    stage.credit_asset(sender, asset_id, bought);
                    let _ = stage.credit_xcr(sender, Amount::from_bits(budget - spent));
                }
                BundleOp::SellToken {
                    asset_id,
                    units,
                    min_price_bits,
                } => {
                    if let Err(e) = stage.debit_asset(sender, asset_id, *units) {
                        return Ok((reject(ledger, *batch_id, e), false));
                    }
                    let (sold, proceeds) =
                        match stage.sell_into_bids(asset_id, *units, *min_price_bits) {
                            Ok(v) => v,
                            Err(e) => return Ok((reject(ledger, *batch_id, e), false)),
                        };
                    if sold < *units {
                        return Ok((
                            reject(
                                ledger,
                                *batch_id,
                                "reverted: insufficient bid liquidity for exact bundle sell",
                            ),
                            false,
                        ));
                    }
                    let _ = stage.credit_xcr(sender, Amount::from_bits(proceeds));
                }
            }
        }

        let final_bal = stage.pocket_bal(sender).unwrap_or(Amount::ZERO);
        let net_debit = initial_bal.checked_sub(final_bal).unwrap_or(Amount::ZERO);
        if net_debit > *max_xcr_debit {
            return Ok((
                reject(
                    ledger,
                    *batch_id,
                    "reverted by Post-Condition Guard: net XCR debit exceeded max_xcr_debit",
                ),
                false,
            ));
        }

        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        let op_len = ops.len();
        let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
        ledger.append_nosync(WalRecord::UpsertLaneOrBundle {
            tx_id: *batch_id,
            lane_update: None,
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *batch_id,
                amount: net_debit,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "composable Bundle settled all {op_len} ops atomically (net debit {})",
                    net_debit.format_symbolic()
                ),
            },
            true,
        ))
    }
}
