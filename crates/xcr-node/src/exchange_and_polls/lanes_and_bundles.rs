// SPDX-License-Identifier: Apache-2.0

//! Parallel lane payments and bundles of operations that apply together or not at all.

use super::*;

pub(super) fn handle_parallel_lane_pay(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::ParallelLanePay {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq,
        amount,
        fee,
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
                    amount: *amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "parallel lane payment already settled".to_owned(),
                },
                false,
            ));
        }
        let expected_seq = ledger
            .lane_nonces
            .get(&(*sender, *lane_id))
            .copied()
            .unwrap_or(0);
        let expected_id =
            parallel_lane_pay_digest(sender, recipient, *lane_id, *lane_seq, *amount, *fee);
        if *lane_id == 0
            || *lane_id > 10_000
            || *lane_seq != expected_seq
            || expected_id != *tx_id
            || amount.is_zero()
            || *fee < min_fee
            || !verify_bundle_or_lane_sig(sender_pubkey, sender, tx_id, sig65)
        {
            return Ok((
                reject(
                    ledger,
                    *tx_id,
                    "invalid parallel 2D lane sequence or signature",
                ),
                false,
            ));
        }
        if let Err(e) = ledger.check_deposit_filter_allowed(sender, recipient, *amount) {
            return Ok((reject(ledger, *tx_id, e), false));
        }
        let mut stage = StagedLedger::new(ledger);
        let Some(tot) = amount.checked_add(*fee) else {
            return Ok((reject(ledger, *tx_id, "overflow"), false));
        };
        if let Err(e) = stage.debit_xcr(sender, tot) {
            return Ok((reject(ledger, *tx_id, e), false));
        }
        if let Err(e) = stage.credit_xcr(recipient, *amount) {
            return Ok((reject(ledger, *tx_id, e), false));
        }
        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
        ledger.append_nosync(WalRecord::UpsertLaneOrBundle {
            tx_id: *tx_id,
            lane_update: Some((*sender, *lane_id, expected_seq + 1)),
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
                amount: *amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "parallel ticket lane #{lane_id} (seq {lane_seq}) settled {}",
                    amount.format_symbolic()
                ),
            },
            true,
        ))
    }
}

pub(super) fn handle_execute_bundle(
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
        let expected = bundle_digest(sender, ops_bytes, *max_xcr_debit, *fee, salt);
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

        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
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
