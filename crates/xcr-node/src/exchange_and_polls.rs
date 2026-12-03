// SPDX-License-Identifier: Apache-2.0

//! Exchange, identity and poll contracts: the order book, converting payments and fees paid in
//! tokens, `@name.xcr` handles, payment lanes and bundles, deeds and endorsements, advisory polls
//! (practice network only) and deposit filters.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;

use xcr_consensus::ProtocolRules;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    BundleOp, LimitOrder, bundle_digest, check_poll_parameter, converting_payment_digest,
    decode_bundle_ops, deed_issue_digest, deed_transfer_digest, deposit_filter_digest,
    endorsement_issue_digest, endorsement_revoke_digest, format_xcr_handle, handle_register_digest,
    handle_transfer_digest, normalize_xcr_handle, order_cancel_digest, parallel_lane_pay_digest,
    poll_create_digest, poll_delegate_digest, poll_vote_digest, registration_fee_for_handle,
    token_fee_transfer_digest, verify_bundle_or_lane_sig, verify_deed_or_endorsement_sig,
    verify_gov_or_shield_sig, verify_handle_sig,
};
use xcr_storage::{
    PersistentLedger, StoredDeed, StoredDepositFilter, StoredEndorsement, StoredOnchainHandle,
    StoredOrder, StoredPoll, WalRecord,
};
#[cfg(test)]
use xcr_types::MIN_BASE_FEE_BITS;
use xcr_types::{Address, Amount, FeeSplit, Hash32};

/// Transactional staging buffer ensuring bundle, order-book and fee-in-token operations
/// either succeed 100% with exact delta conservation or revert with zero partial state.
struct StagedLedger<'a> {
    base: &'a PersistentLedger,
    pockets: BTreeMap<Address, Amount>,
    assets: BTreeMap<(Address, Hash32), u64>,
    orders: BTreeMap<Hash32, StoredOrder>,
    next_seq: u64,
}

type StagedDeltas = (
    Vec<StoredOrder>,
    Vec<(Address, Hash32, u64)>,
    Vec<(Address, Amount)>,
);

impl<'a> StagedLedger<'a> {
    fn new(base: &'a PersistentLedger) -> Self {
        Self {
            base,
            pockets: BTreeMap::new(),
            assets: BTreeMap::new(),
            orders: BTreeMap::new(),
            next_seq: base.max_order_seq + 1,
        }
    }

    fn get_order(&self, oid: &Hash32) -> Option<&StoredOrder> {
        self.orders
            .get(oid)
            .or_else(|| self.base.book_orders.get(oid))
    }

    fn get_order_mut(&mut self, oid: &Hash32) -> Option<&mut StoredOrder> {
        if !self.orders.contains_key(oid) {
            let cloned = self.base.book_orders.get(oid)?.clone();
            self.orders.insert(*oid, cloned);
        }
        self.orders.get_mut(oid)
    }

    fn pocket_exists(&self, addr: &Address) -> bool {
        self.base.pockets.contains_key(addr)
    }

    fn pocket_bal(&self, addr: &Address) -> Option<Amount> {
        if let Some(&b) = self.pockets.get(addr) {
            Some(b)
        } else {
            self.base.pockets.get(addr).map(|p| p.state.balance)
        }
    }

    fn debit_xcr(&mut self, addr: &Address, amt: Amount) -> Result<(), &'static str> {
        let cur = self.pocket_bal(addr).ok_or("Pocket not found")?;
        let new_bal = cur.checked_sub(amt).ok_or("insufficient XCR balance")?;
        self.pockets.insert(*addr, new_bal);
        Ok(())
    }

    fn credit_xcr(&mut self, addr: &Address, amt: Amount) -> Result<(), &'static str> {
        if amt.is_zero() {
            return Ok(());
        }
        let cur = self.pocket_bal(addr).ok_or("recipient Pocket not found")?;
        let new_bal = cur.checked_add(amt).ok_or("XCR balance overflow")?;
        self.pockets.insert(*addr, new_bal);
        Ok(())
    }

    fn asset_bal(&self, owner: &Address, aid: &Hash32) -> u64 {
        if let Some(&u) = self.assets.get(&(*owner, *aid)) {
            u
        } else {
            self.base
                .asset_balances
                .get(&(*owner, *aid))
                .copied()
                .unwrap_or(0)
        }
    }

    fn debit_asset(
        &mut self,
        owner: &Address,
        aid: &Hash32,
        units: u64,
    ) -> Result<(), &'static str> {
        let cur = self.asset_bal(owner, aid);
        if cur < units {
            return Err("insufficient token units");
        }
        self.assets.insert((*owner, *aid), cur - units);
        Ok(())
    }

    fn credit_asset(&mut self, owner: &Address, aid: &Hash32, units: u64) {
        if units == 0 {
            return;
        }
        let cur = self.asset_bal(owner, aid);
        self.assets
            .insert((*owner, *aid), cur.saturating_add(units));
    }

    /// Sells up to `units_to_sell` of `asset_id` into resting `Bid`s (`price >= min_price_bits`).
    /// Returns `(units_sold, xcr_proceeds_bits)`.
    fn sell_into_bids(
        &mut self,
        asset_id: &Hash32,
        mut rem_units: u64,
        min_price_bits: u64,
    ) -> Result<(u64, u64), &'static str> {
        let mut candidate_ids: Vec<(u64, u64, Hash32)> = self
            .base
            .book_orders
            .iter()
            .map(|(oid, base_ord)| self.orders.get(oid).unwrap_or(base_ord))
            .chain(
                self.orders
                    .iter()
                    .filter(|(oid, _)| !self.base.book_orders.contains_key(oid))
                    .map(|(_, ord)| ord),
            )
            .filter(|o| {
                !o.closed
                    && !o.is_sell_asset
                    && o.asset_id == *asset_id
                    && o.remaining_units > 0
                    && o.price_bits_per_unit >= min_price_bits
            })
            .map(|o| (o.price_bits_per_unit, o.seq_priority, o.order_id))
            .collect();
        // Highest bid price first, then earliest seq_priority:
        candidate_ids.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let mut total_sold = 0u64;
        let mut total_xcr_bits = 0u64;
        for (_, _, oid) in candidate_ids {
            if rem_units == 0 {
                break;
            }
            let ord = self.get_order_mut(&oid).unwrap();
            let fill = rem_units.min(ord.remaining_units);
            let trade_bits = LimitOrder::checked_quote_bits(fill, ord.price_bits_per_unit)
                .ok_or("order quote overflow")?;
            let new_esc = ord
                .escrowed_xcr
                .checked_sub(Amount::from_bits(trade_bits))
                .ok_or("corrupt bid escrow")?;
            let bid_maker = ord.maker;
            ord.remaining_units -= fill;
            ord.escrowed_xcr = new_esc;
            if ord.remaining_units == 0 {
                ord.closed = true;
            }
            self.credit_asset(&bid_maker, asset_id, fill);
            rem_units -= fill;
            total_sold += fill;
            total_xcr_bits = total_xcr_bits
                .checked_add(trade_bits)
                .ok_or("XCR proceeds overflow")?;
        }
        Ok((total_sold, total_xcr_bits))
    }

    /// Buys up to `units_to_buy` of `asset_id` from resting `Ask`s (`price <= max_price_bits`),
    /// spending at most `budget_xcr_bits`. Returns `(units_bought, xcr_spent_bits)`.
    fn buy_from_asks(
        &mut self,
        asset_id: &Hash32,
        mut rem_units: u64,
        max_price_bits: u64,
        mut rem_budget_bits: u64,
    ) -> Result<(u64, u64), &'static str> {
        let mut candidate_ids: Vec<(u64, u64, Hash32)> = self
            .base
            .book_orders
            .iter()
            .map(|(oid, base_ord)| self.orders.get(oid).unwrap_or(base_ord))
            .chain(
                self.orders
                    .iter()
                    .filter(|(oid, _)| !self.base.book_orders.contains_key(oid))
                    .map(|(_, ord)| ord),
            )
            .filter(|o| {
                !o.closed
                    && o.is_sell_asset
                    && o.asset_id == *asset_id
                    && o.remaining_units > 0
                    && o.price_bits_per_unit <= max_price_bits
            })
            .map(|o| (o.price_bits_per_unit, o.seq_priority, o.order_id))
            .collect();
        // Lowest ask price first, then earliest seq_priority:
        candidate_ids.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut total_bought = 0u64;
        let mut total_spent_bits = 0u64;
        for (_, _, oid) in candidate_ids {
            if rem_units == 0 {
                break;
            }
            let price = self.get_order(&oid).unwrap().price_bits_per_unit;
            let Some(affordable) = rem_budget_bits.checked_div(price) else {
                continue;
            };
            if affordable == 0 {
                break;
            }
            let ord = self.get_order_mut(&oid).unwrap();
            let fill = rem_units.min(ord.remaining_units).min(affordable);
            let cost_bits =
                LimitOrder::checked_quote_bits(fill, price).ok_or("order quote overflow")?;
            let ask_maker = ord.maker;
            ord.remaining_units -= fill;
            if ord.remaining_units == 0 {
                ord.closed = true;
            }
            self.credit_xcr(&ask_maker, Amount::from_bits(cost_bits))?;
            rem_units -= fill;
            rem_budget_bits -= cost_bits;
            total_bought += fill;
            total_spent_bits += cost_bits;
        }
        Ok((total_bought, total_spent_bits))
    }

    fn into_deltas(self) -> StagedDeltas {
        let order_updates = self.orders.into_values().collect();
        let asset_updates = self
            .assets
            .into_iter()
            .map(|((o, a), u)| (o, a, u))
            .collect();
        let pocket_updates = self.pockets.into_iter().collect();
        (order_updates, asset_updates, pocket_updates)
    }
}

/// Values each request handler may need, computed once per request.
#[derive(Clone, Copy)]
struct HandlerCtx {
    min_fee: Amount,
    /// Advisory polls are accepted ([`ProtocolRules::polls_enabled`]).
    polls_enabled: bool,
}

/// Why a network without polls (mainnet) refuses polls, votes and vote
/// delegation. See `docs/UPGRADES.md`.
pub const POLLS_NOT_ON_THIS_NETWORK: &str = "polls are not part of this network: rule changes go through compute-signalled upgrades (docs/UPGRADES.md)";

/// [`execute_exchange_and_polls_rpc_with_rules`] under the local devnet's genesis rules,
/// for tests.
#[cfg(test)]
pub fn execute_exchange_and_polls_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_exchange_and_polls_rpc_with_rules(
        req,
        ledger,
        unsettled_fee_bits,
        from_p2p_gossip,
        &crate::test_genesis_rules(),
    )
}

pub fn execute_exchange_and_polls_rpc_with_rules(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    execute_exchange_and_polls_rpc_at(
        req,
        ledger,
        unsettled_fee_bits,
        from_p2p_gossip,
        rules,
        now_unix,
    )
}

pub fn execute_exchange_and_polls_rpc_at(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let min_fee = Amount::from_bits(rules.min_base_fee_bits);

    let ctx = HandlerCtx {
        min_fee,
        polls_enabled: rules.polls_enabled,
    };
    match req {
        req @ NodeRpcRequest::PlaceOrder { .. } => {
            handle_place_order(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        req @ NodeRpcRequest::CancelOrder { .. } => {
            handle_cancel_order(req, ledger, unsettled_fee_bits, from_p2p_gossip)
        }

        req @ NodeRpcRequest::ConvertingPayment { .. } => {
            handle_converting_payment(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        req @ NodeRpcRequest::TokenFeeTransfer { .. } => {
            handle_token_fee_transfer(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        NodeRpcRequest::GetOrderBook { asset_id } => {
            let orders = ledger
                .book_orders
                .values()
                .filter(|o| {
                    !o.closed && o.remaining_units > 0 && asset_id.is_none_or(|a| o.asset_id == a)
                })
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
            Ok((NodeRpcResponse::OrderBookSnapshot { orders }, false))
        }

        req @ NodeRpcRequest::RegisterOrTransferHandle { .. } => {
            handle_register_or_transfer_handle(
                req,
                ledger,
                unsettled_fee_bits,
                from_p2p_gossip,
                &ctx,
            )
        }

        req @ NodeRpcRequest::ResolveHandle { .. } => {
            handle_resolve_handle(req, ledger, unsettled_fee_bits, from_p2p_gossip)
        }

        req @ NodeRpcRequest::ParallelLanePay { .. } => {
            handle_parallel_lane_pay(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        req @ NodeRpcRequest::GetDeedsAndEndorsements { .. } => {
            handle_get_deeds_and_endorsements(req, ledger, unsettled_fee_bits, from_p2p_gossip)
        }

        NodeRpcRequest::LookupDeedOrEndorsement { id } => {
            Ok((lookup_deed_or_endorsement(ledger, id), false))
        }

        NodeRpcRequest::GetDepositFilter { owner } => {
            Ok((deposit_filter_record(ledger, owner), false))
        }

        req @ NodeRpcRequest::ExecuteBundle { .. } => {
            handle_execute_bundle(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        req @ NodeRpcRequest::IssueOrTransferDeed { .. } => {
            handle_issue_or_transfer_deed(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        req @ NodeRpcRequest::IssueOrRevokeEndorsement { .. } => {
            handle_issue_or_revoke_endorsement(
                req,
                ledger,
                unsettled_fee_bits,
                from_p2p_gossip,
                &ctx,
            )
        }

        req @ NodeRpcRequest::PollAction { .. } => {
            handle_poll_action(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        req @ NodeRpcRequest::SetDepositFilter { .. } => {
            handle_set_deposit_filter(req, ledger, unsettled_fee_bits, from_p2p_gossip)
        }

        req @ NodeRpcRequest::GetPollSummary => {
            handle_get_poll_summary(req, ledger, unsettled_fee_bits, from_p2p_gossip)
        }

        _ => crate::pools_and_onboarding::execute_pools_and_onboarding_rpc_at(
            req,
            ledger,
            unsettled_fee_bits,
            from_p2p_gossip,
            rules,
            now_unix,
        ),
    }
}

fn handle_place_order(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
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
        if !ord.verify() || *fee < min_fee || !ledger.tokens.contains_key(asset_id) {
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

        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
        ledger.append_nosync(WalRecord::UpsertOrderBook {
            tx_id: *order_id,
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: fs.burned,
        })?;
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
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

fn handle_cancel_order(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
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
        let digest = order_cancel_digest(maker, order_id);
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
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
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

fn handle_converting_payment(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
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
                    accepted: from_p2p_gossip,
                    contract_id: *tx_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "bridged payment already settled".to_owned(),
                },
                false,
            ));
        }
        let expected = converting_payment_digest(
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

        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
        ledger.append_nosync(WalRecord::UpsertOrderBook {
            tx_id: *tx_id,
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: fs.burned,
        })?;
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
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

fn handle_token_fee_transfer(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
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
                    accepted: from_p2p_gossip,
                    contract_id: *xfer_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "fee-in-token transfer already settled".to_owned(),
                },
                false,
            ));
        }
        let expected =
            token_fee_transfer_digest(asset_id, sender, recipient, *units, *fee_token_units, salt);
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

        let fs = FeeSplit::compute(min_fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
        ledger.append_nosync(WalRecord::UpsertOrderBook {
            tx_id: *xfer_id,
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: fs.burned,
        })?;
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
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

fn handle_register_or_transfer_handle(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer,
        tx_id,
        normalized_name,
        actor,
        actor_pubkey,
        target_owner,
        stealth_uri,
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
                    accepted: true,
                    contract_id: *tx_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "handle update already finalized".to_owned(),
                },
                false,
            ));
        }
        let Some(clean) = normalize_xcr_handle(normalized_name) else {
            return Ok((reject(ledger, *tx_id, "invalid @name.xcr format"), false));
        };
        if clean != *normalized_name || stealth_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
            return Ok((
                reject(ledger, *tx_id, "non-canonical handle payload"),
                false,
            ));
        }

        let (new_owner, new_pubkey) = if !*is_transfer {
            if ledger.handles.contains_key(&clean) {
                return Ok((
                    reject(ledger, *tx_id, "handle @name.xcr is already registered"),
                    false,
                ));
            }
            let req_fee = registration_fee_for_handle(&clean);
            let expected = handle_register_digest(&clean, actor, stealth_uri, *fee);
            if *fee < req_fee
                || expected != *tx_id
                || !verify_handle_sig(actor_pubkey, actor, tx_id, sig65)
            {
                return Ok((
                    reject(
                        ledger,
                        *tx_id,
                        "invalid handle registration signature or fee",
                    ),
                    false,
                ));
            }
            (*actor, *actor_pubkey)
        } else {
            let Some(cur_h) = ledger.handles.get(&clean) else {
                return Ok((reject(ledger, *tx_id, "handle not registered"), false));
            };
            let expected =
                handle_transfer_digest(&clean, actor, target_owner, stealth_uri, *fee, salt);
            if cur_h.owner != *actor
                || *fee < min_fee
                || expected != *tx_id
                || !verify_handle_sig(actor_pubkey, actor, tx_id, sig65)
                || !ledger.pockets.contains_key(target_owner)
            {
                return Ok((reject(ledger, *tx_id, "invalid handle transfer"), false));
            }
            (*target_owner, ledger.pockets[target_owner].public_key)
        };

        let Some(cur_bal) = ledger.pockets.get(actor).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *tx_id, "actor Pocket not found"), false));
        };
        let Some(new_bal) = cur_bal.checked_sub(*fee) else {
            return Ok((
                reject(ledger, *tx_id, "insufficient XCR for handle fee"),
                false,
            ));
        };

        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        let reg_epoch = ledger.latest_epoch.0;
        ledger.append_nosync(WalRecord::UpsertHandle {
            tx_id: *tx_id,
            handle: StoredOnchainHandle {
                name: clean.clone(),
                owner: new_owner,
                owner_pubkey: new_pubkey,
                stealth_uri: stealth_uri.clone(),
                registered_epoch: reg_epoch,
            },
            pocket_updates: vec![(*actor, new_bal)],
            fee_burned: fs.burned,
        })?;
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *tx_id,
                amount: *fee,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "on-chain handle `{}` bound to {}",
                    format_xcr_handle(&clean),
                    new_owner.short_hex()
                ),
            },
            true,
        ))
    }
}

fn handle_resolve_handle(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    _from_p2p_gossip: bool,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::ResolveHandle { name } = req else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(clean) = normalize_xcr_handle(name) else {
            return Ok((
                NodeRpcResponse::HandleResolution {
                    found: false,
                    normalized_name: String::new(),
                    owner: Address::default(),
                    stealth_uri: String::new(),
                    registered_epoch: 0,
                },
                false,
            ));
        };
        if let Some(h) = ledger.handles.get(&clean) {
            Ok((
                NodeRpcResponse::HandleResolution {
                    found: true,
                    normalized_name: h.name.clone(),
                    owner: h.owner,
                    stealth_uri: h.stealth_uri.clone(),
                    registered_epoch: h.registered_epoch,
                },
                false,
            ))
        } else {
            Ok((
                NodeRpcResponse::HandleResolution {
                    found: false,
                    normalized_name: clean,
                    owner: Address::default(),
                    stealth_uri: String::new(),
                    registered_epoch: 0,
                },
                false,
            ))
        }
    }
}

fn handle_parallel_lane_pay(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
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
                    accepted: from_p2p_gossip,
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
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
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

fn handle_get_deeds_and_endorsements(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    _from_p2p_gossip: bool,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::GetDeedsAndEndorsements {
        owner_or_subject,
        lane_id,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        let next_lane_seq = owner_or_subject
            .and_then(|o| ledger.lane_nonces.get(&(o, *lane_id)).copied())
            .unwrap_or(0);
        let deeds = ledger
            .deeds
            .values()
            .filter(|a| owner_or_subject.is_none_or(|o| a.owner == o))
            .take(32)
            .map(|a| {
                (
                    a.deed_id,
                    a.issuer,
                    a.owner,
                    a.collection.clone(),
                    a.title.clone(),
                    a.content_hash,
                )
            })
            .collect();
        let endorsements = ledger
            .endorsements
            .values()
            .filter(|att| owner_or_subject.is_none_or(|s| att.subject == s || att.endorser == s))
            .take(32)
            .map(|att| {
                (
                    att.endorsement_id,
                    att.endorser,
                    att.subject,
                    att.schema.clone(),
                    att.claim_commitment,
                    att.expiry_unix,
                    att.revoked,
                )
            })
            .collect();
        Ok((
            NodeRpcResponse::LaneAndDeedSnapshot {
                next_lane_seq,
                deeds,
                endorsements,
            },
            false,
        ))
    }
}

/// One deed or endorsement by id, for checking a deed someone offers you or an endorsement
/// someone shows you. Read-only.
fn lookup_deed_or_endorsement(ledger: &PersistentLedger, id: &Hash32) -> NodeRpcResponse {
    let deeds = ledger
        .deeds
        .get(id)
        .map(|a| {
            (
                a.deed_id,
                a.issuer,
                a.owner,
                a.collection.clone(),
                a.title.clone(),
                a.content_hash,
            )
        })
        .into_iter()
        .collect();
    let endorsements = ledger
        .endorsements
        .get(id)
        .map(|att| {
            (
                att.endorsement_id,
                att.endorser,
                att.subject,
                att.schema.clone(),
                att.claim_commitment,
                att.expiry_unix,
                att.revoked,
            )
        })
        .into_iter()
        .collect();
    NodeRpcResponse::LaneAndDeedSnapshot {
        next_lane_seq: 0,
        deeds,
        endorsements,
    }
}

/// An account's deposit filter. A filter set to "no minimum, no allowlist" is reported as
/// inactive, since it refuses nothing: that is how a filter is cleared.
fn deposit_filter_record(ledger: &PersistentLedger, owner: &Address) -> NodeRpcResponse {
    match ledger.deposit_filters.get(owner) {
        Some(f) => NodeRpcResponse::DepositFilterRecord {
            owner: *owner,
            active: !f.min_deposit.is_zero() || f.strict_allowlist_only,
            min_deposit: f.min_deposit,
            strict_allowlist_only: f.strict_allowlist_only,
            allowlist: f.allowlist.clone(),
        },
        None => NodeRpcResponse::DepositFilterRecord {
            owner: *owner,
            active: false,
            min_deposit: Amount::ZERO,
            strict_allowlist_only: false,
            allowlist: Vec::new(),
        },
    }
}

fn handle_execute_bundle(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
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
                    accepted: from_p2p_gossip,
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
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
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

fn handle_issue_or_transfer_deed(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::IssueOrTransferDeed {
        is_transfer,
        tx_id,
        deed_id,
        actor,
        actor_pubkey,
        recipient,
        collection,
        title,
        content_hash,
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
                    accepted: true,
                    contract_id: *deed_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "deed op already finalized".to_owned(),
                },
                false,
            ));
        }
        if *fee < min_fee || !ledger.pockets.contains_key(recipient) {
            return Ok((reject(ledger, *tx_id, "invalid fee or recipient"), false));
        }
        let Some(cur_bal) = ledger.pockets.get(actor).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *tx_id, "actor Pocket not found"), false));
        };
        let Some(new_bal) = cur_bal.checked_sub(*fee) else {
            return Ok((reject(ledger, *tx_id, "insufficient fee balance"), false));
        };

        let stored_art = if !*is_transfer {
            if ledger.deeds.contains_key(deed_id) {
                return Ok((reject(ledger, *deed_id, "deed already minted"), false));
            }
            let expected = deed_issue_digest(
                actor,
                recipient,
                collection,
                title,
                content_hash,
                *fee,
                salt,
            );
            if expected != *deed_id
                || *tx_id != *deed_id
                || collection.is_empty()
                || title.is_empty()
                || !verify_deed_or_endorsement_sig(actor_pubkey, actor, deed_id, sig65)
            {
                return Ok((reject(ledger, *deed_id, "invalid deed mint"), false));
            }
            StoredDeed {
                deed_id: *deed_id,
                issuer: *actor,
                owner: *recipient,
                collection: collection.clone(),
                title: title.clone(),
                content_hash: *content_hash,
            }
        } else {
            let Some(mut cur_art) = ledger.deeds.get(deed_id).cloned() else {
                return Ok((reject(ledger, *deed_id, "deed not found"), false));
            };
            let expected = deed_transfer_digest(deed_id, actor, recipient, *fee, salt);
            if cur_art.owner != *actor
                || expected != *tx_id
                || !verify_deed_or_endorsement_sig(actor_pubkey, actor, tx_id, sig65)
            {
                return Ok((reject(ledger, *tx_id, "invalid deed transfer"), false));
            }
            cur_art.owner = *recipient;
            cur_art
        };

        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        let art_title = stored_art.title.clone();
        ledger.append_nosync(WalRecord::UpsertDeedOrEndorsement {
            tx_id: *tx_id,
            deed: Some(stored_art),
            endorsement: None,
            pocket_updates: vec![(*actor, new_bal)],
            fee_burned: fs.burned,
        })?;
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *deed_id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "1-of-1 bearer deed `{art_title}` owned by {}",
                    recipient.short_hex()
                ),
            },
            true,
        ))
    }
}

fn handle_issue_or_revoke_endorsement(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::IssueOrRevokeEndorsement {
        is_revoke,
        tx_id,
        endorsement_id,
        endorser,
        endorser_pubkey,
        subject,
        schema,
        claim_commitment,
        expiry_unix,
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
                    accepted: true,
                    contract_id: *endorsement_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "endorsement op already finalized".to_owned(),
                },
                false,
            ));
        }
        if *is_revoke {
            let Some(mut cur_att) = ledger.endorsements.get(endorsement_id).cloned() else {
                return Ok((
                    reject(ledger, *endorsement_id, "endorsement not found"),
                    false,
                ));
            };
            if cur_att.revoked {
                return Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *endorsement_id,
                        amount: Amount::ZERO,
                        new_state_root: ledger.state_merkle_root(),
                        message: "endorsement already revoked".to_owned(),
                    },
                    false,
                ));
            }
            let expected = endorsement_revoke_digest(endorser, endorsement_id);
            if cur_att.endorser != *endorser
                || expected != *tx_id
                || !verify_deed_or_endorsement_sig(endorser_pubkey, endorser, tx_id, sig65)
            {
                return Ok((
                    reject(ledger, *endorsement_id, "invalid endorsement revoke sig"),
                    false,
                ));
            }
            cur_att.revoked = true;
            ledger.append_nosync(WalRecord::UpsertDeedOrEndorsement {
                tx_id: *tx_id,
                deed: None,
                endorsement: Some(cur_att),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
            if !from_p2p_gossip {
                ledger.flush_wal()?;
            }
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *endorsement_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "zero-PII endorsement revoked in 1-RTT".to_owned(),
                },
                true,
            ));
        }

        let expected = endorsement_issue_digest(
            endorser,
            subject,
            schema,
            claim_commitment,
            *expiry_unix,
            *fee,
            salt,
        );
        if ledger.endorsements.contains_key(endorsement_id)
            || expected != *endorsement_id
            || *tx_id != *endorsement_id
            || schema.is_empty()
            || *fee < min_fee
            || !verify_deed_or_endorsement_sig(endorser_pubkey, endorser, endorsement_id, sig65)
        {
            return Ok((
                reject(ledger, *endorsement_id, "invalid endorsement issue"),
                false,
            ));
        }
        let Some(cur_bal) = ledger.pockets.get(endorser).map(|p| p.state.balance) else {
            return Ok((
                reject(ledger, *endorsement_id, "endorser Pocket not found"),
                false,
            ));
        };
        let Some(new_bal) = cur_bal.checked_sub(*fee) else {
            return Ok((reject(ledger, *endorsement_id, "insufficient fee"), false));
        };
        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        ledger.append_nosync(WalRecord::UpsertDeedOrEndorsement {
            tx_id: *tx_id,
            deed: None,
            endorsement: Some(StoredEndorsement {
                endorsement_id: *endorsement_id,
                endorser: *endorser,
                subject: *subject,
                schema: schema.clone(),
                claim_commitment: *claim_commitment,
                expiry_unix: *expiry_unix,
                revoked: false,
            }),
            pocket_updates: vec![(*endorser, new_bal)],
            fee_burned: fs.burned,
        })?;
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *endorsement_id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: format!("issued endorsement `{schema}` for {}", subject.short_hex()),
            },
            true,
        ))
    }
}

fn handle_poll_action(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        min_fee,
        polls_enabled,
    } = *ctx;
    let NodeRpcRequest::PollAction {
        kind,
        tx_id,
        actor,
        actor_pubkey,
        target_id,
        title,
        param_key,
        param_value,
        deadline_unix,
        choice,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if !polls_enabled {
        return Ok((reject(ledger, *tx_id, POLLS_NOT_ON_THIS_NETWORK), false));
    }
    {
        if ledger.spent_nullifiers.contains(tx_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *tx_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "poll action already recorded".to_owned(),
                },
                false,
            ));
        }
        if !ledger.pockets.contains_key(actor) {
            return Ok((reject(ledger, *tx_id, "actor Pocket not found"), false));
        }
        match *kind {
            0 => {
                if let Err(unconst) = check_poll_parameter(param_key, *param_value) {
                    return Ok((reject(ledger, *tx_id, unconst), false));
                }
                let expected =
                    poll_create_digest(actor, title, param_key, *param_value, *deadline_unix, salt);
                if expected != *tx_id
                    || title.is_empty()
                    || !verify_gov_or_shield_sig(actor_pubkey, actor, tx_id, sig65)
                {
                    return Ok((reject(ledger, *tx_id, "invalid poll signature"), false));
                }
                let cur_bal = ledger.pockets[actor].state.balance;
                let Some(new_bal) = cur_bal.checked_sub(min_fee) else {
                    return Ok((reject(ledger, *tx_id, "insufficient fee balance"), false));
                };
                let fs = FeeSplit::compute(min_fee);
                *unsettled_fee_bits =
                    unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
                ledger.append_nosync(WalRecord::UpsertGovOrShield {
                    tx_id: *tx_id,
                    poll: Some(StoredPoll {
                        poll_id: *tx_id,
                        proposer: *actor,
                        title: title.clone(),
                        param_key: param_key.clone(),
                        param_value: *param_value,
                        deadline_unix: *deadline_unix,
                        votes: Vec::new(),
                    }),
                    delegate_update: None,
                    shield: None,
                    pocket_updates: vec![(*actor, new_bal)],
                    fee_burned: fs.burned,
                })?;
                if !from_p2p_gossip {
                    ledger.flush_wal()?;
                }
                Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *tx_id,
                        amount: Amount::ZERO,
                        new_state_root: ledger.state_merkle_root(),
                        message: format!(
                            "constitutional poll `{title}` ({param_key}={param_value}) opened"
                        ),
                    },
                    true,
                ))
            }
            1 => {
                let delegate = Address::from_bytes(target_id.0);
                let expected = poll_delegate_digest(actor, &delegate, salt);
                if expected != *tx_id
                    || !verify_gov_or_shield_sig(actor_pubkey, actor, tx_id, sig65)
                {
                    return Ok((
                        reject(ledger, *tx_id, "invalid delegate delegate sig"),
                        false,
                    ));
                }
                ledger.append_nosync(WalRecord::UpsertGovOrShield {
                    tx_id: *tx_id,
                    poll: None,
                    delegate_update: Some((*actor, delegate)),
                    shield: None,
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
                if !from_p2p_gossip {
                    ledger.flush_wal()?;
                }
                Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *tx_id,
                        amount: ledger.pockets[actor].state.balance,
                        new_state_root: ledger.state_merkle_root(),
                        message: format!(
                            "liquid delegate voting power delegated to {} (0 XCR locked)",
                            delegate.short_hex()
                        ),
                    },
                    true,
                ))
            }
            2 => {
                let Some(mut prop) = ledger.polls.get(target_id).cloned() else {
                    return Ok((reject(ledger, *target_id, "poll not found"), false));
                };
                let expected = poll_vote_digest(target_id, actor, *choice);
                if *choice > 2
                    || expected != *tx_id
                    || !verify_gov_or_shield_sig(actor_pubkey, actor, tx_id, sig65)
                {
                    return Ok((reject(ledger, *tx_id, "invalid poll vote signature"), false));
                }
                if let Some(slot) = prop.votes.iter_mut().find(|(v, _)| v == actor) {
                    slot.1 = *choice;
                } else {
                    prop.votes.push((*actor, *choice));
                }
                ledger.append_nosync(WalRecord::UpsertGovOrShield {
                    tx_id: *tx_id,
                    poll: Some(prop),
                    delegate_update: None,
                    shield: None,
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
                if !from_p2p_gossip {
                    ledger.flush_wal()?;
                }
                let label = match *choice {
                    1 => "YES",
                    0 => "NO",
                    _ => "ABSTAIN",
                };
                Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *target_id,
                        amount: ledger.pockets[actor].state.balance,
                        new_state_root: ledger.state_merkle_root(),
                        message: format!("recorded `{label}` vote on poll"),
                    },
                    true,
                ))
            }
            _ => Ok((reject(ledger, *tx_id, "unknown poll action"), false)),
        }
    }
}

fn handle_set_deposit_filter(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::SetDepositFilter {
        tx_id,
        owner,
        owner_pubkey,
        min_deposit,
        strict_allowlist_only,
        allowlist,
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
                    accepted: true,
                    contract_id: *tx_id,
                    amount: *min_deposit,
                    new_state_root: ledger.state_merkle_root(),
                    message: "deposit filter already set".to_owned(),
                },
                false,
            ));
        }
        let expected =
            deposit_filter_digest(owner, *min_deposit, *strict_allowlist_only, allowlist, salt);
        if expected != *tx_id
            || allowlist.len() > 16
            || !ledger.pockets.contains_key(owner)
            || !verify_gov_or_shield_sig(owner_pubkey, owner, tx_id, sig65)
        {
            return Ok((
                reject(ledger, *tx_id, "invalid deposit filter signature"),
                false,
            ));
        }
        ledger.append_nosync(WalRecord::UpsertGovOrShield {
            tx_id: *tx_id,
            poll: None,
            delegate_update: None,
            shield: Some(StoredDepositFilter {
                owner: *owner,
                min_deposit: *min_deposit,
                strict_allowlist_only: *strict_allowlist_only,
                allowlist: allowlist.clone(),
            }),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })?;
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *tx_id,
                amount: *min_deposit,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "deposit filter set (minimum {}, {} approved senders)",
                    min_deposit.format_symbolic(),
                    allowlist.len()
                ),
            },
            true,
        ))
    }
}

fn handle_get_poll_summary(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    _from_p2p_gossip: bool,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::GetPollSummary = req else {
        unreachable!("dispatched by request type")
    };
    {
        let mut distinct_delegates = BTreeSet::new();
        let mut delegate_weight_sum: HashMap<Address, u128> =
            HashMap::with_capacity(ledger.poll_delegations.len());
        for (&delegator, &delegate) in &ledger.poll_delegations {
            distinct_delegates.insert(delegate);
            if let Some(sp) = ledger.pockets.get(&delegator) {
                *delegate_weight_sum.entry(delegate).or_insert(0) +=
                    sp.state.balance.bits() as u128;
            }
        }
        let choice_bucket = |ch: u8| -> usize {
            match ch {
                0 => 0,
                1 => 1,
                _ => 2,
            }
        };
        let polls = ledger
            .polls
            .values()
            .rev()
            .take(16)
            .map(|p| {
                let direct_map: HashMap<Address, u8> = p.votes.iter().copied().collect();
                let mut tallies = [0u128; 3];
                for (&voter, &ch) in &direct_map {
                    let own_w = ledger
                        .pockets
                        .get(&voter)
                        .map_or(0u128, |sp| sp.state.balance.bits() as u128);
                    let del_w = delegate_weight_sum.get(&voter).copied().unwrap_or(0);
                    tallies[choice_bucket(ch)] += own_w + del_w;
                }
                // Direct vote overrides delegate vote (also handles self-delegation `delegate == voter`):
                for &voter in direct_map.keys() {
                    if let Some(&delegate) = ledger.poll_delegations.get(&voter)
                        && let Some(&delegate_ch) = direct_map.get(&delegate)
                        && let Some(sp) = ledger.pockets.get(&voter)
                    {
                        tallies[choice_bucket(delegate_ch)] -= sp.state.balance.bits() as u128;
                    }
                }
                let no_bits = tallies[0].min(u64::MAX as u128) as u64;
                let yes_bits = tallies[1].min(u64::MAX as u128) as u64;
                let abs_bits = tallies[2].min(u64::MAX as u128) as u64;
                (
                    p.poll_id,
                    p.title.clone(),
                    p.param_key.clone(),
                    p.param_value,
                    yes_bits,
                    no_bits,
                    abs_bits,
                    p.deadline_unix,
                )
            })
            .collect();
        Ok((
            NodeRpcResponse::PollSnapshot {
                polls,
                total_delegates: distinct_delegates.len() as u32,
            },
            false,
        ))
    }
}

fn reject(ledger: &PersistentLedger, id: Hash32, msg: &str) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted: false,
        contract_id: id,
        amount: Amount::ZERO,
        new_state_root: ledger.state_merkle_root(),
        message: format!("rejected: {msg}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;
    use xcr_crypto::domain_hash;
    use xcr_sdk::{
        TokenIssue, compute_claim_commitment, sign_bundle, sign_converting_payment,
        sign_deed_issue, sign_deposit_filter, sign_endorsement_issue, sign_endorsement_revoke,
        sign_handle_register, sign_parallel_lane_pay, sign_poll_create, sign_poll_delegate,
        sign_poll_vote, sign_token_fee_transfer,
    };
    use xcr_types::PocketState;

    #[test]
    fn order_book_handles_lanes_atomic_deeds_and_polls_end_to_end() {
        let dir = env::temp_dir().join(format!("xcr_exchange_polls_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wal_path = dir.join("exchange_polls.wal");

        let alice_seed = [0xA1; 32];
        let bob_seed = [0xB2; 32];
        let zero_xcr_user = [0xC3; 32];

        let akp = xcr_sdk::pocket_keypair(&alice_seed);
        let bkp = xcr_sdk::pocket_keypair(&bob_seed);
        let zkp = xcr_sdk::pocket_keypair(&zero_xcr_user);

        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: xcr_types::EpochId(1),
                minted_emission: Amount::from_credits(100).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        for (kp, credits) in [(&akp, 50u64), (&bkp, 50u64), (&zkp, 0u64)] {
            ledger
                .append(WalRecord::UpsertPocket {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: PocketState::new(
                        Amount::from_credits(credits).unwrap(),
                        Amount::from_credits(100).unwrap(),
                    ),
                })
                .unwrap();
        }

        let mut swap_offers = BTreeMap::new();
        let mut unsettled_fees = 0i64;
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let initial_accounted = ledger.total_live_accounted_bits();

        // 1. Issue tokens `GOLD` (Alice) and `SILVER` (Bob), post bids and asks, then pay a fee in a token and make a converting payment:
        let gold = TokenIssue::sign_new(&alice_seed, "GOLD", 1_000, 0, fee, [1u8; 16]).unwrap();
        let (_, m) = crate::contracts::execute_contract_rpc(
            &NodeRpcRequest::IssueToken {
                asset_id: gold.asset_id,
                issuer: gold.issuer,
                issuer_pubkey: gold.issuer_pubkey,
                ticker: gold.ticker,
                total_supply: gold.total_supply,
                decimals: gold.decimals,
                fee: gold.fee,
                salt: gold.salt,
                sig65: gold.sig65,
            },
            &mut ledger,
            &mut swap_offers,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(m);

        // Give a user with no XCR 50 GOLD, so they can send it and pay the fee in GOLD.
        let (snd, spk, xid, xsig) = xcr_sdk::sign_token_send(
            &alice_seed,
            &gold.asset_id,
            &zkp.address(),
            50,
            fee,
            [2u8; 16],
        );
        let (_, m2) = crate::contracts::execute_contract_rpc(
            &NodeRpcRequest::SendToken {
                xfer_id: xid,
                asset_id: gold.asset_id,
                sender: snd,
                sender_pubkey: spk,
                recipient: zkp.address(),
                units: 50,
                fee,
                salt: [2u8; 16],
                sig65: xsig,
            },
            &mut ledger,
            &mut swap_offers,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(m2);
        assert!(ledger.pockets[&zkp.address()].state.balance.is_zero());

        // Bob posts a resting Bid on GOLD: 100 units @ 10,000 bits (0.01 XCR) each -> escrows 1.00 XCR
        let bid = LimitOrder::sign_new(
            &bob_seed,
            gold.asset_id,
            false,
            100,
            10_000,
            false,
            fee,
            [3u8; 16],
        )
        .unwrap();
        let (_, m3) = execute_exchange_and_polls_rpc(
            &NodeRpcRequest::PlaceOrder {
                order_id: bid.order_id,
                maker: bid.maker,
                maker_pubkey: bid.maker_pubkey,
                asset_id: bid.asset_id,
                is_sell_asset: false,
                asset_units: bid.asset_units,
                price_bits_per_unit: bid.price_bits_per_unit,
                immediate_or_cancel: false,
                fee: bid.fee,
                salt: bid.salt,
                sig65: bid.sig65,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(m3);

        // The user with no XCR sends 20 GOLD to Alice and pays the fee with 1 GOLD:
        let (bsnd, bpk, bxid, bsig) = sign_token_fee_transfer(
            &zero_xcr_user,
            &gold.asset_id,
            &akp.address(),
            20,
            1,
            [4u8; 16],
        )
        .unwrap();
        let (b_resp, m4) = execute_exchange_and_polls_rpc(
            &NodeRpcRequest::TokenFeeTransfer {
                xfer_id: bxid,
                asset_id: gold.asset_id,
                sender: bsnd,
                sender_pubkey: bpk,
                recipient: akp.address(),
                units: 20,
                fee_token_units: 1,
                salt: [4u8; 16],
                sig65: bsig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(
            m4 && matches!(
                b_resp,
                NodeRpcResponse::ContractReceipt { accepted: true, .. }
            )
        );

        // Cross-Asset Auto-Bridged Payment: Alice spends 10 GOLD -> delivers 0.10 XCR to Zero-XCR user!
        let (payer, ppk, br_id, br_sig) = sign_converting_payment(
            &alice_seed,
            &zkp.address(),
            &gold.asset_id,
            10,
            None,
            100_000,
            fee,
            [5u8; 16],
        )
        .unwrap();
        let (_, m5) = execute_exchange_and_polls_rpc(
            &NodeRpcRequest::ConvertingPayment {
                tx_id: br_id,
                payer,
                payer_pubkey: ppk,
                recipient: zkp.address(),
                in_asset_id: gold.asset_id,
                max_in_units: 10,
                out_asset_id: None,
                min_out_amount_or_units: 100_000,
                fee,
                salt: [5u8; 16],
                sig65: br_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(m5);

        // 2. Register @alice.xcr on-chain handle:
        let (hname, howner, hpk, hfee, htx, hsig) =
            sign_handle_register(&alice_seed, "@Alice.xcr", "xcrstealth2_test").unwrap();
        let (_, m6) = execute_exchange_and_polls_rpc(
            &NodeRpcRequest::RegisterOrTransferHandle {
                is_transfer: false,
                tx_id: htx,
                normalized_name: hname,
                actor: howner,
                actor_pubkey: hpk,
                target_owner: howner,
                stealth_uri: "xcrstealth2_test".to_owned(),
                fee: hfee,
                salt: [0u8; 16],
                sig65: hsig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(m6 && ledger.handles.contains_key("alice"));

        // 3. Parallel 2D Nonce Lanes (#7 & #3 concurrently) + Bundle + Post-Condition revert test:
        for lane in [7u32, 3u32] {
            let (ls, lpk, ltx, lsig) = sign_parallel_lane_pay(
                &alice_seed,
                &bkp.address(),
                lane,
                0,
                Amount::from_chips(50).unwrap(),
                fee,
            )
            .unwrap();
            let (_, ml) = execute_exchange_and_polls_rpc(
                &NodeRpcRequest::ParallelLanePay {
                    tx_id: ltx,
                    sender: ls,
                    sender_pubkey: lpk,
                    recipient: bkp.address(),
                    lane_id: lane,
                    lane_seq: 0,
                    amount: Amount::from_chips(50).unwrap(),
                    fee,
                    sig65: lsig,
                },
                &mut ledger,
                &mut unsettled_fees,
                false,
            )
            .unwrap();
            assert!(ml);
        }

        // Post-Condition Guard MUST revert if max_xcr_debit < actual debit!
        let ops = vec![
            BundleOp::TransferXcr {
                to: bkp.address(),
                amount: Amount::from_credits(2).unwrap(),
            },
            BundleOp::TransferAsset {
                asset_id: gold.asset_id,
                to: bkp.address(),
                units: 5,
            },
        ];
        let (bs, b_pk, ops_raw, bad_bid, bad_sig) = sign_bundle(
            &alice_seed,
            &ops,
            Amount::from_credits(1).unwrap(),
            fee,
            [6u8; 16],
        )
        .unwrap();
        let (rev_resp, rev_mut) = execute_exchange_and_polls_rpc(
            &NodeRpcRequest::ExecuteBundle {
                batch_id: bad_bid,
                sender: bs,
                sender_pubkey: b_pk,
                ops_bytes: ops_raw,
                max_xcr_debit: Amount::from_credits(1).unwrap(),
                fee,
                salt: [6u8; 16],
                sig65: bad_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(!rev_mut);
        assert!(matches!(
            rev_resp,
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
        ));

        // Valid Post-Condition Guard commits all ops atomically:
        let (bs2, b_pk2, ops_raw2, ok_bid, ok_sig) = sign_bundle(
            &alice_seed,
            &ops,
            Amount::from_credits(3).unwrap(),
            fee,
            [7u8; 16],
        )
        .unwrap();
        let (_, ok_mut) = execute_exchange_and_polls_rpc(
            &NodeRpcRequest::ExecuteBundle {
                batch_id: ok_bid,
                sender: bs2,
                sender_pubkey: b_pk2,
                ops_bytes: ops_raw2,
                max_xcr_debit: Amount::from_credits(3).unwrap(),
                fee,
                salt: [7u8; 16],
                sig65: ok_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(ok_mut);

        // 4. 1-of-1 Deed + Zero-PII Endorsement + 1-RTT Revoke:
        let chash = domain_hash("DEED", &[b"Hardware Credchip #0001"]);
        let (ais, apk, art_id, asig) = sign_deed_issue(
            &alice_seed,
            &bkp.address(),
            "CREDCHIP-GEN1",
            "Unit #0001",
            chash,
            fee,
            [8u8; 16],
        )
        .unwrap();
        let (_, ma) = execute_exchange_and_polls_rpc(
            &NodeRpcRequest::IssueOrTransferDeed {
                is_transfer: false,
                tx_id: art_id,
                deed_id: art_id,
                actor: ais,
                actor_pubkey: apk,
                recipient: bkp.address(),
                collection: "CREDCHIP-GEN1".to_owned(),
                title: "Unit #0001".to_owned(),
                content_hash: chash,
                fee,
                salt: [8u8; 16],
                sig65: asig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(ma);

        let comm = compute_claim_commitment("AML-CLEAN-2027", &[9u8; 16]);
        let (att, att_pk, att_id, att_sig) = sign_endorsement_issue(
            &alice_seed,
            &bkp.address(),
            "ISO-CLEAN-V1",
            comm,
            1_900_000_000,
            fee,
            [9u8; 16],
        )
        .unwrap();
        let (_, matt) = execute_exchange_and_polls_rpc(
            &NodeRpcRequest::IssueOrRevokeEndorsement {
                is_revoke: false,
                tx_id: att_id,
                endorsement_id: att_id,
                endorser: att,
                endorser_pubkey: att_pk,
                subject: bkp.address(),
                schema: "ISO-CLEAN-V1".to_owned(),
                claim_commitment: comm,
                expiry_unix: 1_900_000_000,
                fee,
                salt: [9u8; 16],
                sig65: att_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(matt);
        let (ratt, rpk, rtx, rsig) = sign_endorsement_revoke(&alice_seed, &att_id);
        let (_, mrev) = execute_exchange_and_polls_rpc(
            &NodeRpcRequest::IssueOrRevokeEndorsement {
                is_revoke: true,
                tx_id: rtx,
                endorsement_id: att_id,
                endorser: ratt,
                endorser_pubkey: rpk,
                subject: Address::default(),
                schema: String::new(),
                claim_commitment: Hash32::ZERO,
                expiry_unix: 0,
                fee: Amount::ZERO,
                salt: [0u8; 16],
                sig65: rsig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(mrev && ledger.endorsements[&att_id].revoked);

        // 5. Poll delegation, a poll and a vote, then a deposit filter against dust:
        let (del, del_pk, dtx, dsig) = sign_poll_delegate(&bob_seed, &akp.address(), [10u8; 16]);
        let (_, mdel) = execute_exchange_and_polls_rpc(
            &NodeRpcRequest::PollAction {
                kind: 1,
                tx_id: dtx,
                actor: del,
                actor_pubkey: del_pk,
                target_id: Hash32(akp.address().0),
                title: String::new(),
                param_key: String::new(),
                param_value: 0,
                deadline_unix: 0,
                choice: 0,
                salt: [10u8; 16],
                sig65: dsig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(mdel);

        let (pr, pr_pk, pid, psig) = sign_poll_create(
            &alice_seed,
            "Tune Relay Floor",
            "min_relay_fee_bits",
            450,
            1_900_000_000,
            [11u8; 16],
        )
        .unwrap();
        let poll = NodeRpcRequest::PollAction {
            kind: 0,
            tx_id: pid,
            actor: pr,
            actor_pubkey: pr_pk,
            target_id: Hash32::ZERO,
            title: "Tune Relay Floor".to_owned(),
            param_key: "min_relay_fee_bits".to_owned(),
            param_value: 450,
            deadline_unix: 1_900_000_000,
            choice: 0,
            salt: [11u8; 16],
            sig65: psig,
        };
        // Mainnet has no polls: the same valid poll is refused and changes nothing.
        let mainnet_rules =
            *xcr_consensus::RuleSchedule::for_network(xcr_consensus::NetworkProfile::Mainnet)
                .rules_at(xcr_types::EpochId(0));
        let fees_before = unsettled_fees;
        let (main_resp, main_mut) = execute_exchange_and_polls_rpc_with_rules(
            &poll,
            &mut ledger,
            &mut unsettled_fees,
            false,
            &mainnet_rules,
        )
        .unwrap();
        assert!(!main_mut && !ledger.polls.contains_key(&pid));
        assert_eq!(unsettled_fees, fees_before);
        assert!(
            matches!(&main_resp, NodeRpcResponse::ContractReceipt { accepted: false, message, .. }
                if message.contains("polls are not part of this network"))
        );

        let (_, mp) =
            execute_exchange_and_polls_rpc(&poll, &mut ledger, &mut unsettled_fees, false).unwrap();
        assert!(mp);

        let (vt, vpk, vid, vsig) = sign_poll_vote(&alice_seed, &pid, 1).unwrap();
        let (_, mv) = execute_exchange_and_polls_rpc(
            &NodeRpcRequest::PollAction {
                kind: 2,
                tx_id: vid,
                actor: vt,
                actor_pubkey: vpk,
                target_id: pid,
                title: String::new(),
                param_key: String::new(),
                param_value: 0,
                deadline_unix: 0,
                choice: 1,
                salt: [0u8; 16],
                sig65: vsig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(mv);

        // Set DepositFilter on Bob (min_deposit = 1.00 XCR) and confirm 0.01 XCR dust is blocked!
        let (so, spk2, stx, ssig) = sign_deposit_filter(
            &bob_seed,
            Amount::from_credits(1).unwrap(),
            false,
            &[],
            [12u8; 16],
        )
        .unwrap();
        let (_, msh) = execute_exchange_and_polls_rpc(
            &NodeRpcRequest::SetDepositFilter {
                tx_id: stx,
                owner: so,
                owner_pubkey: spk2,
                min_deposit: Amount::from_credits(1).unwrap(),
                strict_allowlist_only: false,
                allowlist: Vec::new(),
                salt: [12u8; 16],
                sig65: ssig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(msh);
        assert!(
            ledger
                .check_deposit_filter_allowed(
                    &akp.address(),
                    &bkp.address(),
                    Amount::from_chips(1).unwrap()
                )
                .is_err()
        );

        // Verify exact mathematical XCR supply conservation across all exchange and poll contracts
        // (70% worker + 15% SecurityEndurancePool + 15% burned across 11 base-fee txs + 1 handle reg):
        let endurance_bits = 11 * (FeeSplit::compute(fee).endurance_deposit.bits() as u128)
            + (FeeSplit::compute(hfee).endurance_deposit.bits() as u128);
        let final_accounted = ledger.total_live_accounted_bits();
        assert_eq!(
            initial_accounted,
            final_accounted
                + (ledger.total_burned.bits() as u128)
                + (unsettled_fees as u128)
                + endurance_bits
        );

        // Verify crash-safe WAL replay reproduces identical state_merkle_root()!
        let root_before = ledger.state_merkle_root();
        drop(ledger);
        let reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.state_merkle_root(), root_before);
        let _ = fs::remove_dir_all(&dir);
    }
}
