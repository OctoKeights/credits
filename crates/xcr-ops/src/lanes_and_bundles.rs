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

//! Parallel lane payments, moving a lane forward, and bundles of operations that apply together
//! or not at all.

use xcr_contracts::lanes_and_bundles::{
    BundleOp, MAX_LANE_ID, bundle_digest, check_lane_advance, check_lane_pay_not_before,
    decode_bundle_ops, lane_advance_digest, next_lane_seq, parallel_lane_pay_digest,
    parallel_lane_pay_v2_digest, verify_bundle_or_lane_sig_in,
};
use xcr_contracts::order_book::LimitOrder;
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Address, Amount, ChainDomain, Hash32};
use xcr_wire::rpc::NodeRpcRequest;

use crate::staged_ledger::StagedLedger;
use crate::{Change, Ctx, Outcome, already_done, charge_split, reject};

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

/// `ParallelLanePay` and `ParallelLanePayV2`: a payment on one of the sender's numbered lanes,
/// in that lane's sequence. One `UpsertLaneOrBundle` record moves the XCR, stores the lane's
/// next number and pays the fee.
pub fn lane_pay(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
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
    settle_lane_pay(chain, &pay, state, ctx)
}

fn settle_lane_pay(
    chain: &ChainDomain,
    pay: &LanePay<'_>,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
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
    if state.spent_nullifiers.contains(tx_id) {
        return already_done(
            state,
            *tx_id,
            amount,
            "parallel lane payment already settled",
        );
    }
    let expected_seq = state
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
        && fee >= ctx.min_fee
        && verify_bundle_or_lane_sig_in(state, sender_pubkey, sender, tx_id, sig65);
    // A payment that is too early is told so, whatever the lane's number is now. Nothing is
    // written, so its id is not spent and the same payment can be sent again later. The time
    // is the seal's, never this node's clock.
    if signed_ok
        && let Some(not_before) = not_before_unix
        && let Err(e) = check_lane_pay_not_before(not_before, ctx.now_unix)
    {
        return reject(state, *tx_id, &e.to_string());
    }
    if !signed_ok || lane_seq != expected_seq {
        return reject(
            state,
            *tx_id,
            "invalid parallel 2D lane sequence or signature",
        );
    }
    let Some(next_seq) = next_lane_seq(expected_seq) else {
        return reject(
            state,
            *tx_id,
            "this payment lane has no sequence numbers left",
        );
    };
    if let Err(e) = state.check_deposit_filter_allowed(sender, recipient, amount) {
        return reject(state, *tx_id, e);
    }
    let mut stage = StagedLedger::new(state);
    let Some(tot) = amount.checked_add(fee) else {
        return reject(state, *tx_id, "overflow");
    };
    if let Err(e) = stage.debit_xcr(sender, tot) {
        return reject(state, *tx_id, e);
    }
    if let Err(e) = stage.credit_xcr(recipient, amount) {
        return reject(state, *tx_id, e);
    }
    let fs = charge_split(ctx.supply_floor_bps, fee);
    let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
    Change::receipt(
        vec![WalRecord::UpsertLaneOrBundle {
            tx_id: *tx_id,
            lane_update: Some((*sender, lane_id, next_seq)),
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: fs.burned,
        }],
        Some(fs),
        *tx_id,
        amount,
        format!(
            "parallel ticket lane #{lane_id} (seq {lane_seq}) settled {}",
            amount.format_symbolic()
        ),
    )
}

/// `LaneAdvance`: the owner moves a lane forward without paying anyone, so every payment
/// already signed on the lane with a lower sequence number can never be made. One record lowers
/// the owner's Pocket by the fee, stores the lane's new number and spends the operation's id.
pub fn lane_advance(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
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
    if state.spent_nullifiers.contains(tx_id) {
        return already_done(
            state,
            *tx_id,
            Amount::ZERO,
            "this payment lane was already moved forward by this request",
        );
    }
    if lane_advance_digest(chain, sender, *lane_id, *new_seq, *fee) != *tx_id
        || !verify_bundle_or_lane_sig_in(state, sender_pubkey, sender, tx_id, sig65)
    {
        return reject(state, *tx_id, "invalid lane advance signature");
    }
    if *fee < ctx.min_fee {
        return reject(state, *tx_id, "the fee is below the network minimum");
    }
    let current_seq = state
        .lane_nonces
        .get(&(*sender, *lane_id))
        .copied()
        .unwrap_or(0);
    if let Err(e) = check_lane_advance(*lane_id, current_seq, *new_seq) {
        return reject(state, *tx_id, &e.to_string());
    }
    let mut stage = StagedLedger::new(state);
    if let Err(e) = stage.debit_xcr(sender, *fee) {
        return reject(state, *tx_id, e);
    }
    let fs = charge_split(ctx.supply_floor_bps, *fee);
    let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
    Change::receipt(
        vec![WalRecord::UpsertLaneOrBundle {
            tx_id: *tx_id,
            lane_update: Some((*sender, *lane_id, *new_seq)),
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: fs.burned,
        }],
        Some(fs),
        *tx_id,
        Amount::ZERO,
        format!(
            "payment lane #{lane_id} moved forward from {current_seq} to {new_seq}: every \
             payment signed on it below {new_seq} is cancelled"
        ),
    )
}

/// `ExecuteBundle`: runs a signed list of transfers and trades on a scratch view of the ledger
/// and writes their combined effect as one `UpsertLaneOrBundle` record, or nothing if any op
/// fails or the sender's net XCR debit exceeds `max_xcr_debit`.
pub fn bundle(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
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
    if state.spent_nullifiers.contains(batch_id) {
        return already_done(state, *batch_id, Amount::ZERO, "Bundle already finalized");
    }
    let Some(ops) = decode_bundle_ops(ops_bytes) else {
        return reject(state, *batch_id, "malformed Bundle ops");
    };
    let expected = bundle_digest(chain, sender, ops_bytes, *max_xcr_debit, *fee, salt);
    if expected != *batch_id
        || *fee < ctx.min_fee
        || !verify_bundle_or_lane_sig_in(state, sender_pubkey, sender, batch_id, sig65)
    {
        return reject(state, *batch_id, "invalid Bundle signature");
    }

    let mut stage = StagedLedger::new(state);
    let Some(initial_bal) = stage.pocket_bal(sender) else {
        return reject(state, *batch_id, "sender Pocket not found");
    };
    if let Err(e) = stage.debit_xcr(sender, *fee) {
        return reject(state, *batch_id, e);
    }

    for op in &ops {
        match op {
            BundleOp::TransferXcr { to, amount } => {
                if amount.is_zero() || !stage.pocket_exists(to) {
                    return reject(state, *batch_id, "reverted: invalid TransferXcr op");
                }
                if let Err(e) = state.check_deposit_filter_allowed(sender, to, *amount) {
                    return reject(state, *batch_id, e);
                }
                if let Err(e) = stage.debit_xcr(sender, *amount) {
                    return reject(state, *batch_id, e);
                }
                if let Err(e) = stage.credit_xcr(to, *amount) {
                    return reject(state, *batch_id, e);
                }
            }
            BundleOp::TransferAsset {
                asset_id,
                to,
                units,
            } => {
                if *units == 0 || !stage.pocket_exists(to) {
                    return reject(state, *batch_id, "reverted: invalid TransferAsset op");
                }
                if let Err(e) = stage.debit_asset(sender, asset_id, *units) {
                    return reject(state, *batch_id, e);
                }
                stage.credit_asset(to, asset_id, *units);
            }
            BundleOp::BuyToken {
                asset_id,
                units,
                max_price_bits,
            } => {
                let Some(budget) = LimitOrder::checked_quote_bits(*units, *max_price_bits) else {
                    return reject(state, *batch_id, "reverted: quote overflow");
                };
                if let Err(e) = stage.debit_xcr(sender, Amount::from_bits(budget)) {
                    return reject(state, *batch_id, e);
                }
                let (bought, spent) =
                    match stage.buy_from_asks(asset_id, *units, *max_price_bits, budget) {
                        Ok(v) => v,
                        Err(e) => return reject(state, *batch_id, e),
                    };
                if bought < *units {
                    return reject(
                        state,
                        *batch_id,
                        "reverted: insufficient ask liquidity for exact bundle buy",
                    );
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
                    return reject(state, *batch_id, e);
                }
                let (sold, proceeds) = match stage.sell_into_bids(asset_id, *units, *min_price_bits)
                {
                    Ok(v) => v,
                    Err(e) => return reject(state, *batch_id, e),
                };
                if sold < *units {
                    return reject(
                        state,
                        *batch_id,
                        "reverted: insufficient bid liquidity for exact bundle sell",
                    );
                }
                let _ = stage.credit_xcr(sender, Amount::from_bits(proceeds));
            }
        }
    }

    let final_bal = stage.pocket_bal(sender).unwrap_or(Amount::ZERO);
    let net_debit = initial_bal.checked_sub(final_bal).unwrap_or(Amount::ZERO);
    if net_debit > *max_xcr_debit {
        return reject(
            state,
            *batch_id,
            "reverted by Post-Condition Guard: net XCR debit exceeded max_xcr_debit",
        );
    }

    let fs = charge_split(ctx.supply_floor_bps, *fee);
    let op_len = ops.len();
    let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
    Change::receipt(
        vec![WalRecord::UpsertLaneOrBundle {
            tx_id: *batch_id,
            lane_update: None,
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: fs.burned,
        }],
        Some(fs),
        *batch_id,
        net_debit,
        format!(
            "composable Bundle settled all {op_len} ops atomically (net debit {})",
            net_debit.format_symbolic()
        ),
    )
}
