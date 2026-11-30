//! Pool, price and onboarding contracts:
//! 1. **Original private pool** (`MLSAG` RingCT, Pedersen notes and a supply turnstile)
//! 2. **Liquidity pools** (`x * y = k`) and **best-price swaps** across pools and the order book
//! 3. **Reference prices** (trimmed median of reports) and **local-currency invoices**
//! 4. **Free daily transfers** (3 a day per funded Pocket)
//! 5. **Held payments** for recipients not registered yet, **drops** (`xcrdrop1_`) and
//!    **burn receipts**
//! 6. **Restricted keys** that can never withdraw (`PollOnly` / `TradeOnly`)

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_consensus::ProtocolRules;
use xcr_crypto::{EdwardsPoint, Scalar, domain_hash};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, ShieldedNoteWire};
use xcr_sdk::{
    FREE_TRANSFER_MIN_BALANCE_BITS, FREE_TRANSFERS_PER_DAY, KEY_ROLE_POLL_ONLY,
    KEY_ROLE_TRADE_ONLY, LimitOrder, RingCtSignature, best_price_swap_digest, burn_receipt_digest,
    compute_trimmed_median_micros, drop_create_digest, drop_secret_hash, fiat_cents_to_xcr,
    free_transfer_digest, held_payment_claim_digest, held_payment_create_digest, is_valid_feed_id,
    isqrt_u128, local_currency_pay_digest, pool_liquidity_digest, pool_swap_out,
    price_report_digest, restricted_key_bind_digest, restricted_key_use_digest,
    shield_deposit_digest, verify_free_transfer_sig, verify_gift_or_burn_sig, verify_pocket_sig,
    verify_pool_sig, verify_price_sig, verify_restricted_key_sig,
};
use xcr_storage::{
    PersistentLedger, StoredDrop, StoredHeldPayment, StoredLiquidityPool, StoredOrder,
    StoredShieldedNote, WalRecord,
};
#[cfg(test)]
use xcr_types::MIN_BASE_FEE_BITS;
use xcr_types::{Address, Amount, FeeSplit, Hash32, PocketState};

/// Canonical signing message digest for a `1-of-N` `MLSAG` RingCT shielded transfer / unshielding.
pub fn shield_ring_transfer_digest(
    ring_indices: &[u32],
    out_note_id: Option<&Hash32>,
    unshield_recipient: Option<&Address>,
    unshield_amount: Amount,
    fee: Amount,
) -> Hash32 {
    let mut idx_bytes = Vec::with_capacity(ring_indices.len() * 4);
    for &idx in ring_indices {
        idx_bytes.extend_from_slice(&idx.to_le_bytes());
    }
    let mut out_tag = [0u8; 33];
    if let Some(nid) = out_note_id {
        out_tag[0] = 1;
        out_tag[1..33].copy_from_slice(nid.as_bytes());
    }
    let mut unsh_tag = [0u8; 33];
    if let Some(r) = unshield_recipient {
        unsh_tag[0] = 1;
        unsh_tag[1..33].copy_from_slice(r.as_bytes());
    }
    domain_hash(
        "XCR.SHIELD.RING_TX.V1",
        &[
            &idx_bytes,
            &out_tag,
            &unsh_tag,
            &unshield_amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

fn validate_wire_note(n: &ShieldedNoteWire) -> Option<StoredShieldedNote> {
    let _ = EdwardsPoint::from_bytes(&n.1)?;
    let _ = EdwardsPoint::from_bytes(&n.2)?;
    let _ = EdwardsPoint::from_bytes(&n.3)?;
    let expected_id = domain_hash("XCR.SHIELD.NOTE_ID.V1", &[&n.1, &n.2, &n.3]);
    if expected_id != n.0 {
        return None;
    }
    Some(StoredShieldedNote {
        note_id: n.0,
        one_time_pub: n.1,
        pedersen_commit: n.2,
        ephemeral_pub: n.3,
        view_tag: n.4,
        encrypted_payload: n.5,
    })
}

/// Values each request handler may need, computed once per request.
#[derive(Clone, Copy)]
struct HandlerCtx {
    min_fee: Amount,
    now_unix: u64,
    /// Advisory polls are accepted ([`ProtocolRules::polls_enabled`]).
    polls_enabled: bool,
}

/// [`execute_pools_and_onboarding_rpc_with_rules`] under the local devnet's genesis rules, for
/// tests.
#[cfg(test)]
pub fn execute_pools_and_onboarding_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_pools_and_onboarding_rpc_with_rules(
        req,
        ledger,
        unsettled_fee_bits,
        from_p2p_gossip,
        &crate::test_genesis_rules(),
    )
}

pub fn execute_pools_and_onboarding_rpc_with_rules(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let min_fee = Amount::from_bits(rules.min_base_fee_bits);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let ctx = HandlerCtx {
        min_fee,
        now_unix,
        polls_enabled: rules.polls_enabled,
    };
    match req {
        // ====================================================================
        // 1. Original private pool (`MLSAG` RingCT + turnstile)
        // ====================================================================
        req @ NodeRpcRequest::ShieldDeposit { .. } => {
            handle_shield_deposit(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        req @ NodeRpcRequest::ShieldRingTransfer { .. } => {
            handle_shield_ring_transfer(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        req @ NodeRpcRequest::GetShieldedNotes { .. } => {
            handle_get_shielded_notes(req, ledger, unsettled_fee_bits, from_p2p_gossip)
        }

        // ====================================================================
        // 2. Liquidity pools (`x * y = k`) and best-price swaps
        // ====================================================================
        req @ NodeRpcRequest::PoolLiquidity { .. } => {
            handle_pool_liquidity(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        req @ NodeRpcRequest::BestPriceSwap { .. } => {
            handle_best_price_swap(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        // ====================================================================
        // 3. Reference prices (trimmed median) and local-currency invoices
        // ====================================================================
        req @ NodeRpcRequest::GetPoolsAndPrices => {
            handle_get_pools_and_prices(req, ledger, unsettled_fee_bits, from_p2p_gossip)
        }

        req @ NodeRpcRequest::SubmitPriceReport { .. } => {
            handle_submit_price_report(req, ledger, unsettled_fee_bits, from_p2p_gossip)
        }

        req @ NodeRpcRequest::LocalCurrencyPayment { .. } => {
            handle_local_currency_payment(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        // ====================================================================
        // 4. Free daily transfers
        // ====================================================================
        req @ NodeRpcRequest::FreeDailyTransfer { .. } => {
            handle_free_transfer(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        // ====================================================================
        // 5. Held payments, drops and burn receipts
        // ====================================================================
        req @ NodeRpcRequest::CreateHeldPayment { .. } => {
            handle_create_held_payment(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        req @ NodeRpcRequest::ClaimOrReclaimHeldPayment { .. } => {
            handle_claim_or_reclaim_held_payment(
                req,
                ledger,
                unsettled_fee_bits,
                from_p2p_gossip,
                &ctx,
            )
        }

        req @ NodeRpcRequest::CreateDrop { .. } => {
            handle_create_drop(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        req @ NodeRpcRequest::ClaimOrReclaimDrop { .. } => {
            handle_claim_or_reclaim_drop(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        req @ NodeRpcRequest::BurnWithReceipt { .. } => {
            handle_burn_with_receipt(req, ledger, unsettled_fee_bits, from_p2p_gossip, &ctx)
        }

        // ====================================================================
        // 6. Restricted keys that can never withdraw (`PollOnly` / `TradeOnly`)
        // ====================================================================
        req @ NodeRpcRequest::BindOrUseRestrictedKey { .. } => handle_bind_or_use_restricted_key(
            req,
            ledger,
            unsettled_fee_bits,
            from_p2p_gossip,
            &ctx,
        ),

        _ => Ok(crate::pq_pool::execute_pq_pool_rpc(
            req,
            ledger,
            unsettled_fee_bits,
            from_p2p_gossip,
            rules.min_base_fee_bits,
        )?
        .unwrap_or((
            NodeRpcResponse::Error("unsupported contract RPC".to_owned()),
            false,
        ))),
    }
}

fn handle_shield_deposit(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::ShieldDeposit {
        tx_id,
        depositor,
        depositor_pubkey,
        amount,
        fee,
        note,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(tx_id) {
            return Ok((
                already_ok(ledger, *tx_id, *amount, "shield deposit recorded"),
                false,
            ));
        }
        let expected = shield_deposit_digest(depositor, &note.0, *amount, *fee);
        let Some(stored_note) = validate_wire_note(note) else {
            return Ok((
                reject(ledger, *tx_id, "malformed shielded Pedersen note"),
                false,
            ));
        };
        if expected != *tx_id
            || !verify_pocket_sig(depositor_pubkey, depositor, tx_id, sig65)
            || amount.is_zero()
            || *fee < min_fee
        {
            return Ok((
                reject(ledger, *tx_id, "invalid ShieldDeposit signature or fee"),
                false,
            ));
        }
        let Some(tot) = amount.checked_add(*fee) else {
            return Ok((reject(ledger, *tx_id, "amount + fee overflow"), false));
        };
        let Some(cur_bal) = ledger.pockets.get(depositor).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *tx_id, "depositor Pocket not found"), false));
        };
        let Some(new_bal) = cur_bal.checked_sub(tot) else {
            return Ok((
                reject(ledger, *tx_id, "insufficient depositor balance"),
                false,
            ));
        };
        let Some(new_pool_bal) = ledger.shielded_pool_balance.checked_add(*amount) else {
            return Ok((reject(ledger, *tx_id, "shielded pool overflow"), false));
        };
        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        let note_index = ledger.shielded_notes.len();
        ledger.append_nosync(WalRecord::UpsertShieldedPool {
            tx_id: *tx_id,
            key_image_nullifier: None,
            new_notes: vec![stored_note],
            new_pool_balance: new_pool_bal,
            pocket_updates: vec![(*depositor, new_bal)],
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
                    "shielded {} into Pedersen Note #{note_index} (pool={})",
                    amount.format_symbolic(),
                    new_pool_bal.format_symbolic()
                ),
            },
            true,
        ))
    }
}

fn handle_shield_ring_transfer(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::ShieldRingTransfer {
        tx_id,
        ring_indices,
        out_note,
        unshield_recipient,
        unshield_amount,
        fee,
        ring_sig_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(tx_id) {
            return Ok((
                already_ok(ledger, *tx_id, *unshield_amount, "RingCT transfer recorded"),
                false,
            ));
        }
        if !(1..=16).contains(&ring_indices.len()) || *fee < min_fee {
            return Ok((reject(ledger, *tx_id, "invalid ring size or fee"), false));
        }
        let expected = shield_ring_transfer_digest(
            ring_indices,
            out_note.as_ref().map(|n| &n.0),
            unshield_recipient.as_ref(),
            *unshield_amount,
            *fee,
        );
        if expected != *tx_id {
            return Ok((
                reject(ledger, *tx_id, "RingCT tx_id digest mismatch"),
                false,
            ));
        }
        let Some(ring_sig) = RingCtSignature::from_bytes(ring_sig_bytes) else {
            return Ok((reject(ledger, *tx_id, "malformed RingCtSignature"), false));
        };
        let ki_nullifier = Hash32::from_bytes(ring_sig.key_image);
        if ledger.spent_nullifiers.contains(&ki_nullifier) {
            return Ok((
                reject(
                    ledger,
                    *tx_id,
                    "double-spend blocked: KeyImage already spent",
                ),
                false,
            ));
        }

        // Enforce unique ring member indices & gather `(one_time_pub, pedersen_commit)`:
        let mut seen_idx = BTreeSet::new();
        let mut ring_members = Vec::with_capacity(ring_indices.len());
        for &idx in ring_indices {
            let idx_usize = idx as usize;
            if !seen_idx.insert(idx) || idx_usize >= ledger.shielded_notes.len() {
                return Ok((
                    reject(
                        ledger,
                        *tx_id,
                        "duplicate or out-of-bounds ring decoy index",
                    ),
                    false,
                ));
            }
            let sn = &ledger.shielded_notes[idx_usize];
            ring_members.push((sn.one_time_pub, sn.pedersen_commit));
        }

        let mut new_notes = Vec::new();
        let b = EdwardsPoint::basepoint_b();
        let Some(public_exit) = unshield_amount.checked_add(*fee) else {
            return Ok((reject(ledger, *tx_id, "unshield + fee overflow"), false));
        };
        // Turnstile invariant: aggregate shielded pool can NEVER go negative!
        let Some(new_pool_bal) = ledger.shielded_pool_balance.checked_sub(public_exit) else {
            return Ok((
                reject(
                    ledger,
                    *tx_id,
                    "Turnstile violation: exceeds shielded pool balance",
                ),
                false,
            ));
        };

        let target_commit = if let Some(wn) = out_note {
            let Some(sn) = validate_wire_note(wn) else {
                return Ok((
                    reject(ledger, *tx_id, "invalid output shielded note"),
                    false,
                ));
            };
            let Some(out_c) = EdwardsPoint::from_bytes(&sn.pedersen_commit) else {
                return Ok((
                    reject(ledger, *tx_id, "invalid output note commitment"),
                    false,
                ));
            };
            new_notes.push(sn);
            out_c + (Scalar::from_u64(public_exit.bits()) * &b)
        } else {
            if unshield_amount.is_zero() {
                return Ok((
                    reject(
                        ledger,
                        *tx_id,
                        "RingCT transfer has neither output note nor unshield",
                    ),
                    false,
                ));
            }
            Scalar::from_u64(public_exit.bits()) * &b
        };

        if !ring_sig.verify(tx_id, &ring_members, &target_commit) {
            return Ok((
                reject(
                    ledger,
                    *tx_id,
                    "MLSAG RingCT or Pedersen balance verification failed",
                ),
                false,
            ));
        }

        let mut pocket_updates = Vec::new();
        if !unshield_amount.is_zero() {
            let Some(rcpt) = unshield_recipient else {
                return Ok((reject(ledger, *tx_id, "missing unshield_recipient"), false));
            };
            if let Err(reason) =
                ledger.check_deposit_filter_allowed(&Address::default(), rcpt, *unshield_amount)
            {
                return Ok((reject(ledger, *tx_id, reason), false));
            }
            let Some(cur_r) = ledger.pockets.get(rcpt).map(|p| p.state.balance) else {
                return Ok((
                    reject(ledger, *tx_id, "unshield recipient Pocket not found"),
                    false,
                ));
            };
            let Some(new_r) = cur_r.checked_add(*unshield_amount) else {
                return Ok((reject(ledger, *tx_id, "recipient balance overflow"), false));
            };
            pocket_updates.push((*rcpt, new_r));
        }

        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        let ring_n = ring_indices.len();
        ledger.append_nosync(WalRecord::UpsertShieldedPool {
            tx_id: *tx_id,
            key_image_nullifier: Some(ki_nullifier),
            new_notes,
            new_pool_balance: new_pool_bal,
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
                amount: *unshield_amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "verified 1-of-{ring_n} MLSAG RingCT transfer (KeyImage={}..)",
                    &ki_nullifier.to_hex()[..12]
                ),
            },
            true,
        ))
    }
}

fn handle_get_shielded_notes(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    _from_p2p_gossip: bool,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::GetShieldedNotes { start_index } = req else {
        unreachable!("dispatched by request type")
    };
    {
        let total_notes = ledger.shielded_notes.len() as u32;
        let start = (*start_index as usize).min(ledger.shielded_notes.len());
        // Max 6 notes per UDP packet (`6 * 177 = 1,062 B` < 1,200B WAN QUIC MTU):
        let notes = ledger.shielded_notes[start..]
            .iter()
            .take(6)
            .map(|n| {
                (
                    n.note_id,
                    n.one_time_pub,
                    n.pedersen_commit,
                    n.ephemeral_pub,
                    n.view_tag,
                    n.encrypted_payload,
                )
            })
            .collect();
        Ok((
            NodeRpcResponse::ShieldedPoolSnapshot {
                total_notes,
                pool_balance: ledger.shielded_pool_balance,
                notes,
            },
            false,
        ))
    }
}

fn handle_pool_liquidity(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::PoolLiquidity {
        is_remove,
        tx_id,
        provider,
        provider_pubkey,
        asset_id,
        xcr_amount,
        asset_units_or_lp_shares,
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
                already_ok(ledger, *tx_id, *xcr_amount, "pool liquidity recorded"),
                false,
            ));
        }
        let expected = pool_liquidity_digest(
            *is_remove,
            provider,
            asset_id,
            *xcr_amount,
            *asset_units_or_lp_shares,
            *fee,
            salt,
        );
        if expected != *tx_id
            || !verify_pool_sig(provider_pubkey, provider, tx_id, sig65)
            || *fee < min_fee
            || *asset_units_or_lp_shares == 0
            || !ledger.tokens.contains_key(asset_id)
        {
            return Ok((
                reject(ledger, *tx_id, "invalid pool liquidity signature or token"),
                false,
            ));
        }
        let ticker = ledger.tokens[asset_id].ticker.clone();
        let Some(cur_xcr) = ledger.pockets.get(provider).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *tx_id, "provider Pocket not found"), false));
        };
        let cur_units = ledger
            .asset_balances
            .get(&(*provider, *asset_id))
            .copied()
            .unwrap_or(0);
        let cur_lp = ledger
            .amm_lp_shares
            .get(&(*provider, *asset_id))
            .copied()
            .unwrap_or(0);
        let mut pool =
            ledger
                .liquidity_pools
                .get(asset_id)
                .cloned()
                .unwrap_or(StoredLiquidityPool {
                    asset_id: *asset_id,
                    reserve_xcr: Amount::ZERO,
                    reserve_asset: 0,
                    total_lp_shares: 0,
                });

        if !*is_remove {
            let add_units = *asset_units_or_lp_shares;
            if xcr_amount.is_zero() || cur_units < add_units {
                return Ok((
                    reject(
                        ledger,
                        *tx_id,
                        "insufficient token balance for pool deposit",
                    ),
                    false,
                ));
            }
            let Some(tot_debit) = xcr_amount.checked_add(*fee) else {
                return Ok((reject(ledger, *tx_id, "XCR overflow"), false));
            };
            let Some(new_xcr) = cur_xcr.checked_sub(tot_debit) else {
                return Ok((reject(ledger, *tx_id, "insufficient XCR balance"), false));
            };
            let minted_lp = if pool.total_lp_shares == 0 {
                isqrt_u128((xcr_amount.bits() as u128) * (add_units as u128))
            } else {
                let by_xcr = ((xcr_amount.bits() as u128) * (pool.total_lp_shares as u128))
                    / (pool.reserve_xcr.bits() as u128);
                let by_ast = ((add_units as u128) * (pool.total_lp_shares as u128))
                    / (pool.reserve_asset as u128);
                u64::try_from(by_xcr.min(by_ast)).unwrap_or(0)
            };
            if minted_lp == 0 {
                return Ok((
                    reject(ledger, *tx_id, "liquidity deposit too small for LP share"),
                    false,
                ));
            }
            let Some(new_rxcr) = pool.reserve_xcr.checked_add(*xcr_amount) else {
                return Ok((reject(ledger, *tx_id, "pool XCR reserve overflow"), false));
            };
            let Some(new_rast) = pool.reserve_asset.checked_add(add_units) else {
                return Ok((reject(ledger, *tx_id, "pool asset reserve overflow"), false));
            };
            let Some(new_tot_lp) = pool.total_lp_shares.checked_add(minted_lp) else {
                return Ok((reject(ledger, *tx_id, "LP supply overflow"), false));
            };
            pool.reserve_xcr = new_rxcr;
            pool.reserve_asset = new_rast;
            pool.total_lp_shares = new_tot_lp;

            let fs = FeeSplit::compute(*fee);
            *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
            ledger.append_nosync(WalRecord::UpsertLiquidityPool {
                tx_id: *tx_id,
                pool: Some(pool),
                lp_updates: vec![(*provider, *asset_id, cur_lp + minted_lp)],
                order_updates: Vec::new(),
                asset_updates: vec![(*provider, *asset_id, cur_units - add_units)],
                pocket_updates: vec![(*provider, new_xcr)],
                fee_burned: fs.burned,
            })?;
            if !from_p2p_gossip {
                ledger.flush_wal()?;
            }
            Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *tx_id,
                    amount: *xcr_amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: format!(
                        "added {} + {add_units} `{ticker}` -> minted {minted_lp} LP shares",
                        xcr_amount.format_symbolic()
                    ),
                },
                true,
            ))
        } else {
            let burn_lp = *asset_units_or_lp_shares;
            if cur_lp < burn_lp || pool.total_lp_shares < burn_lp || pool.total_lp_shares == 0 {
                return Ok((reject(ledger, *tx_id, "insufficient LP shares"), false));
            }
            let out_xcr_bits = (((pool.reserve_xcr.bits() as u128) * (burn_lp as u128))
                / (pool.total_lp_shares as u128)) as u64;
            let out_units = (((pool.reserve_asset as u128) * (burn_lp as u128))
                / (pool.total_lp_shares as u128)) as u64;
            let out_xcr = Amount::from_bits(out_xcr_bits);
            if out_xcr < *xcr_amount || out_units == 0 {
                return Ok((
                    reject(ledger, *tx_id, "pool withdrawal below min_xcr"),
                    false,
                ));
            }
            let Some(after_credit) = cur_xcr.checked_add(out_xcr) else {
                return Ok((reject(ledger, *tx_id, "provider XCR overflow"), false));
            };
            let Some(new_xcr) = after_credit.checked_sub(*fee) else {
                return Ok((reject(ledger, *tx_id, "insufficient XCR for fee"), false));
            };
            let Some(reserve_left) = pool.reserve_xcr.checked_sub(out_xcr) else {
                return Ok((reject(ledger, *tx_id, "pool XCR reserve too low"), false));
            };
            pool.reserve_xcr = reserve_left;
            pool.reserve_asset -= out_units;
            pool.total_lp_shares -= burn_lp;

            let fs = FeeSplit::compute(*fee);
            *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
            ledger.append_nosync(WalRecord::UpsertLiquidityPool {
                tx_id: *tx_id,
                pool: Some(pool),
                lp_updates: vec![(*provider, *asset_id, cur_lp - burn_lp)],
                order_updates: Vec::new(),
                asset_updates: vec![(*provider, *asset_id, cur_units.saturating_add(out_units))],
                pocket_updates: vec![(*provider, new_xcr)],
                fee_burned: fs.burned,
            })?;
            if !from_p2p_gossip {
                ledger.flush_wal()?;
            }
            Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *tx_id,
                    amount: out_xcr,
                    new_state_root: ledger.state_merkle_root(),
                    message: format!(
                        "burned {burn_lp} LP -> withdrew {} + {out_units} `{ticker}`",
                        out_xcr.format_symbolic()
                    ),
                },
                true,
            ))
        }
    }
}

fn handle_best_price_swap(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::BestPriceSwap {
        tx_id,
        trader,
        trader_pubkey,
        asset_id,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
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
                already_ok(ledger, *tx_id, Amount::ZERO, "best-price swap recorded"),
                false,
            ));
        }
        let expected = best_price_swap_digest(
            trader,
            asset_id,
            *is_buy_asset,
            *amount_in_bits_or_units,
            *min_out_units_or_bits,
            *fee,
            salt,
        );
        if expected != *tx_id
            || !verify_pool_sig(trader_pubkey, trader, tx_id, sig65)
            || *fee < min_fee
            || *amount_in_bits_or_units == 0
            || !ledger.tokens.contains_key(asset_id)
        {
            return Ok((
                reject(ledger, *tx_id, "invalid BestPriceSwap signature"),
                false,
            ));
        }
        let ticker = ledger.tokens[asset_id].ticker.clone();
        let Some(trader_xcr) = ledger.pockets.get(trader).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *tx_id, "trader Pocket not found"), false));
        };
        let trader_units = ledger
            .asset_balances
            .get(&(*trader, *asset_id))
            .copied()
            .unwrap_or(0);

        if *is_buy_asset {
            let dx_bits = *amount_in_bits_or_units;
            let Some(tot_xcr_needed) = Amount::from_bits(dx_bits).checked_add(*fee) else {
                return Ok((reject(ledger, *tx_id, "XCR input + fee overflow"), false));
            };
            if trader_xcr < tot_xcr_needed {
                return Ok((reject(ledger, *tx_id, "insufficient trader XCR"), false));
            }

            // 1) Quote the liquidity pool (`x * y = k`):
            let amm_out = ledger
                .liquidity_pools
                .get(asset_id)
                .and_then(|p| pool_swap_out(p.reserve_xcr.bits(), p.reserve_asset, dx_bits))
                .unwrap_or(0);

            // 2) Quote Limit Orderbook (`Ask`s sorted lowest price first):
            let (ob_units, ob_spent_bits, ob_orders, ob_maker_credits) =
                quote_orderbook_buy(ledger, asset_id, dx_bits);

            if amm_out >= ob_units && amm_out > 0 && amm_out >= *min_out_units_or_bits {
                let mut pool = ledger.liquidity_pools[asset_id].clone();
                let k_before = (pool.reserve_xcr.bits() as u128) * (pool.reserve_asset as u128);
                pool.reserve_xcr = pool
                    .reserve_xcr
                    .checked_add(Amount::from_bits(dx_bits))
                    .ok_or_else(|| io::Error::other("pool XCR overflow"))?;
                pool.reserve_asset -= amm_out;
                let k_after = (pool.reserve_xcr.bits() as u128) * (pool.reserve_asset as u128);
                if k_after < k_before {
                    return Ok((reject(ledger, *tx_id, "pool k-invariant violated"), false));
                }
                let Some(new_xcr) = trader_xcr.checked_sub(tot_xcr_needed) else {
                    return Ok((reject(ledger, *tx_id, "insufficient XCR"), false));
                };
                let fs = FeeSplit::compute(*fee);
                *unsettled_fee_bits =
                    unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
                ledger.append_nosync(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: Some(pool),
                    lp_updates: Vec::new(),
                    order_updates: Vec::new(),
                    asset_updates: vec![(*trader, *asset_id, trader_units.saturating_add(amm_out))],
                    pocket_updates: vec![(*trader, new_xcr)],
                    fee_burned: fs.burned,
                })?;
                if !from_p2p_gossip {
                    ledger.flush_wal()?;
                }
                Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *tx_id,
                        amount: Amount::from_bits(dx_bits),
                        new_state_root: ledger.state_merkle_root(),
                        message: format!(
                            "best-price swap via pool: {} -> {amm_out} `{ticker}` (order book offered {ob_units})",
                            Amount::from_bits(dx_bits).format_symbolic()
                        ),
                    },
                    true,
                ))
            } else if ob_units > 0 && ob_units >= *min_out_units_or_bits {
                let mut p_map: BTreeMap<Address, Amount> = BTreeMap::new();
                let Some(trader_after) = Amount::from_bits(ob_spent_bits)
                    .checked_add(*fee)
                    .and_then(|debit| trader_xcr.checked_sub(debit))
                else {
                    return Ok((reject(ledger, *tx_id, "insufficient XCR"), false));
                };
                p_map.insert(*trader, trader_after);
                for (maker, credit_bits) in ob_maker_credits {
                    let base = p_map
                        .get(&maker)
                        .copied()
                        .or_else(|| ledger.pockets.get(&maker).map(|p| p.state.balance))
                        .unwrap_or(Amount::ZERO);
                    p_map.insert(maker, base.saturating_add(Amount::from_bits(credit_bits)));
                }
                let fs = FeeSplit::compute(*fee);
                *unsettled_fee_bits =
                    unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
                ledger.append_nosync(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: None,
                    lp_updates: Vec::new(),
                    order_updates: ob_orders,
                    asset_updates: vec![(
                        *trader,
                        *asset_id,
                        trader_units.saturating_add(ob_units),
                    )],
                    pocket_updates: p_map.into_iter().collect(),
                    fee_burned: fs.burned,
                })?;
                if !from_p2p_gossip {
                    ledger.flush_wal()?;
                }
                Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *tx_id,
                        amount: Amount::from_bits(ob_spent_bits),
                        new_state_root: ledger.state_merkle_root(),
                        message: format!(
                            "best-price swap via order book: {} -> {ob_units} `{ticker}` (pool offered {amm_out})",
                            Amount::from_bits(ob_spent_bits).format_symbolic()
                        ),
                    },
                    true,
                ))
            } else {
                Ok((
                    reject(
                        ledger,
                        *tx_id,
                        "best-price swap: output below min_out on both the pool and the order book",
                    ),
                    false,
                ))
            }
        } else {
            let dx_units = *amount_in_bits_or_units;
            if trader_units < dx_units || trader_xcr < *fee {
                return Ok((
                    reject(ledger, *tx_id, "insufficient asset units or XCR fee"),
                    false,
                ));
            }
            let amm_out_bits = ledger
                .liquidity_pools
                .get(asset_id)
                .and_then(|p| pool_swap_out(p.reserve_asset, p.reserve_xcr.bits(), dx_units))
                .unwrap_or(0);
            let (ob_sold, ob_out_bits, ob_orders, ob_maker_assets) =
                quote_orderbook_sell(ledger, asset_id, dx_units);
            let ob_effective = if ob_sold == dx_units { ob_out_bits } else { 0 };

            if amm_out_bits >= ob_effective
                && amm_out_bits > 0
                && amm_out_bits >= *min_out_units_or_bits
            {
                let mut pool = ledger.liquidity_pools[asset_id].clone();
                let k_before = (pool.reserve_xcr.bits() as u128) * (pool.reserve_asset as u128);
                pool.reserve_asset = pool.reserve_asset.saturating_add(dx_units);
                let Some(reserve_left) = pool
                    .reserve_xcr
                    .checked_sub(Amount::from_bits(amm_out_bits))
                else {
                    return Ok((reject(ledger, *tx_id, "pool XCR reserve too low"), false));
                };
                pool.reserve_xcr = reserve_left;
                let k_after = (pool.reserve_xcr.bits() as u128) * (pool.reserve_asset as u128);
                if k_after < k_before {
                    return Ok((reject(ledger, *tx_id, "pool k-invariant violated"), false));
                }
                let new_xcr = trader_xcr
                    .checked_add(Amount::from_bits(amm_out_bits))
                    .and_then(|v| v.checked_sub(*fee))
                    .ok_or_else(|| io::Error::other("XCR overflow"))?;
                let fs = FeeSplit::compute(*fee);
                *unsettled_fee_bits =
                    unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
                ledger.append_nosync(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: Some(pool),
                    lp_updates: Vec::new(),
                    order_updates: Vec::new(),
                    asset_updates: vec![(*trader, *asset_id, trader_units - dx_units)],
                    pocket_updates: vec![(*trader, new_xcr)],
                    fee_burned: fs.burned,
                })?;
                if !from_p2p_gossip {
                    ledger.flush_wal()?;
                }
                Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *tx_id,
                        amount: Amount::from_bits(amm_out_bits),
                        new_state_root: ledger.state_merkle_root(),
                        message: format!(
                            "best-price swap via pool: sold {dx_units} `{ticker}` -> {}",
                            Amount::from_bits(amm_out_bits).format_symbolic()
                        ),
                    },
                    true,
                ))
            } else if ob_effective > 0 && ob_effective >= *min_out_units_or_bits {
                let mut a_map: BTreeMap<(Address, Hash32), u64> = BTreeMap::new();
                a_map.insert((*trader, *asset_id), trader_units - dx_units);
                for (maker, gain_u) in ob_maker_assets {
                    let base = a_map
                        .get(&(maker, *asset_id))
                        .copied()
                        .or_else(|| ledger.asset_balances.get(&(maker, *asset_id)).copied())
                        .unwrap_or(0);
                    a_map.insert((maker, *asset_id), base.saturating_add(gain_u));
                }
                let Some(new_xcr) = trader_xcr
                    .checked_add(Amount::from_bits(ob_effective))
                    .and_then(|v| v.checked_sub(*fee))
                else {
                    return Ok((reject(ledger, *tx_id, "insufficient XCR for fee"), false));
                };
                let fs = FeeSplit::compute(*fee);
                *unsettled_fee_bits =
                    unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
                ledger.append_nosync(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: None,
                    lp_updates: Vec::new(),
                    order_updates: ob_orders,
                    asset_updates: a_map.into_iter().map(|((o, a), u)| (o, a, u)).collect(),
                    pocket_updates: vec![(*trader, new_xcr)],
                    fee_burned: fs.burned,
                })?;
                if !from_p2p_gossip {
                    ledger.flush_wal()?;
                }
                Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *tx_id,
                        amount: Amount::from_bits(ob_effective),
                        new_state_root: ledger.state_merkle_root(),
                        message: format!(
                            "best-price swap via order book: sold {dx_units} `{ticker}` -> {}",
                            Amount::from_bits(ob_effective).format_symbolic()
                        ),
                    },
                    true,
                ))
            } else {
                Ok((
                    reject(ledger, *tx_id, "best-price swap: sell output below min_out"),
                    false,
                ))
            }
        }
    }
}

fn handle_get_pools_and_prices(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    _from_p2p_gossip: bool,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::GetPoolsAndPrices = req else {
        unreachable!("dispatched by request type")
    };
    {
        let pools = ledger
            .liquidity_pools
            .values()
            .filter(|p| p.total_lp_shares > 0)
            .take(24)
            .map(|p| {
                let ticker = ledger
                    .tokens
                    .get(&p.asset_id)
                    .map(|a| a.ticker.clone())
                    .unwrap_or_else(|| "ASSET".to_owned());
                (
                    p.asset_id,
                    ticker,
                    p.reserve_xcr,
                    p.reserve_asset,
                    p.total_lp_shares,
                )
            })
            .collect();
        let feeds = ledger
            .price_feeds
            .iter()
            .take(24)
            .filter_map(|(fid, reps)| {
                let prices: Vec<u64> = reps.values().map(|&(p, _)| p).collect();
                let med = compute_trimmed_median_micros(&prices)?;
                let max_ts = reps.values().map(|&(_, ts)| ts).max().unwrap_or(0);
                Some((fid.clone(), med, reps.len() as u32, max_ts))
            })
            .collect();
        Ok((
            NodeRpcResponse::PoolsAndPricesSnapshot { pools, feeds },
            false,
        ))
    }
}

fn handle_submit_price_report(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::SubmitPriceReport {
        tx_id,
        reporter,
        reporter_pubkey,
        feed_id,
        price_micros,
        timestamp_unix,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(tx_id) {
            return Ok((
                already_ok(ledger, *tx_id, Amount::ZERO, "price report recorded"),
                false,
            ));
        }
        let expected = price_report_digest(reporter, feed_id, *price_micros, *timestamp_unix);
        if !is_valid_feed_id(feed_id)
            || *price_micros == 0
            || expected != *tx_id
            || !verify_price_sig(reporter_pubkey, reporter, tx_id, sig65)
        {
            return Ok((
                reject(ledger, *tx_id, "invalid price report signature"),
                false,
            ));
        }
        let rep_bal = ledger
            .pockets
            .get(reporter)
            .map(|p| p.state.balance.bits())
            .unwrap_or(0);
        if rep_bal < FREE_TRANSFER_MIN_BALANCE_BITS {
            return Ok((
                reject(
                    ledger,
                    *tx_id,
                    "a price reporter's Pocket must hold >= 1.000000 XCR",
                ),
                false,
            ));
        }
        if let Some(prev_ts) = ledger
            .price_feeds
            .get(feed_id)
            .and_then(|m| m.get(reporter))
            .map(|&(_, ts)| ts)
            && *timestamp_unix <= prev_ts
        {
            return Ok((reject(ledger, *tx_id, "stale price report"), false));
        }
        ledger.append_nosync(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: *tx_id,
            oracle_report: Some((feed_id.clone(), *reporter, *price_micros, *timestamp_unix)),
            free_slot: None,
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })?;
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
        let prices: Vec<u64> = ledger.price_feeds[feed_id]
            .values()
            .map(|&(p, _)| p)
            .collect();
        let med = compute_trimmed_median_micros(&prices).unwrap_or(*price_micros);
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *tx_id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "price `{feed_id}` updated -> trimmed median = {}.{:06} ({} reporters)",
                    med / 1_000_000,
                    med % 1_000_000,
                    prices.len()
                ),
            },
            true,
        ))
    }
}

fn handle_local_currency_payment(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::LocalCurrencyPayment {
        tx_id,
        payer,
        payer_pubkey,
        recipient,
        feed_id,
        fiat_cents,
        max_xcr_spend,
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
                already_ok(ledger, *tx_id, *max_xcr_spend, "fiat payment settled"),
                false,
            ));
        }
        let expected = local_currency_pay_digest(
            payer,
            recipient,
            feed_id,
            *fiat_cents,
            *max_xcr_spend,
            *fee,
            salt,
        );
        if expected != *tx_id
            || !verify_price_sig(payer_pubkey, payer, tx_id, sig65)
            || *fee < min_fee
        {
            return Ok((
                reject(ledger, *tx_id, "invalid LocalCurrencyPayment signature"),
                false,
            ));
        }
        let Some(reps) = ledger.price_feeds.get(feed_id) else {
            return Ok((reject(ledger, *tx_id, "price feed not found"), false));
        };
        let prices: Vec<u64> = reps.values().map(|&(p, _)| p).collect();
        let Some(med_micros) = compute_trimmed_median_micros(&prices) else {
            return Ok((reject(ledger, *tx_id, "no current price reports"), false));
        };
        let Some(xcr_due) = fiat_cents_to_xcr(*fiat_cents, med_micros) else {
            return Ok((
                reject(ledger, *tx_id, "fiat-to-XCR conversion failed"),
                false,
            ));
        };
        if xcr_due > *max_xcr_spend {
            return Ok((
                reject(
                    ledger,
                    *tx_id,
                    "XCR at the reference price exceeds max_xcr_spend",
                ),
                false,
            ));
        }
        if let Err(reason) = ledger.check_deposit_filter_allowed(payer, recipient, xcr_due) {
            return Ok((reject(ledger, *tx_id, reason), false));
        }
        let Some(tot) = xcr_due.checked_add(*fee) else {
            return Ok((reject(ledger, *tx_id, "overflow"), false));
        };
        let Some(p_cur) = ledger.pockets.get(payer).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *tx_id, "payer Pocket not found"), false));
        };
        let Some(p_new) = p_cur.checked_sub(tot) else {
            return Ok((reject(ledger, *tx_id, "insufficient payer balance"), false));
        };
        let pocket_updates = if payer == recipient {
            vec![(*payer, p_cur.checked_sub(*fee).unwrap_or(p_new))]
        } else {
            let Some(r_cur) = ledger.pockets.get(recipient).map(|p| p.state.balance) else {
                return Ok((reject(ledger, *tx_id, "recipient Pocket not found"), false));
            };
            let Some(r_new) = r_cur.checked_add(xcr_due) else {
                return Ok((reject(ledger, *tx_id, "recipient overflow"), false));
            };
            vec![(*payer, p_new), (*recipient, r_new)]
        };
        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        ledger.append_nosync(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: *tx_id,
            oracle_report: None,
            free_slot: None,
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
                amount: xcr_due,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "settled {}.{:02} via `{feed_id}` ({}.{:06}) -> {}",
                    fiat_cents / 100,
                    fiat_cents % 100,
                    med_micros / 1_000_000,
                    med_micros % 1_000_000,
                    xcr_due.format_symbolic()
                ),
            },
            true,
        ))
    }
}

fn handle_free_transfer(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::FreeDailyTransfer {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        utc_day,
        slot_index,
        amount,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(tx_id) {
            return Ok((
                already_ok(ledger, *tx_id, *amount, "free transfer settled"),
                false,
            ));
        }
        let expected = free_transfer_digest(sender, recipient, *utc_day, *slot_index, *amount);
        if expected != *tx_id
            || !verify_free_transfer_sig(sender_pubkey, sender, tx_id, sig65)
            || *slot_index >= FREE_TRANSFERS_PER_DAY
            || amount.is_zero()
        {
            return Ok((
                reject(ledger, *tx_id, "invalid FreeDailyTransfer signature"),
                false,
            ));
        }
        let cur_day = now_unix / 86_400;
        if !from_p2p_gossip && utc_day.abs_diff(cur_day) > 1 {
            return Ok((
                reject(ledger, *tx_id, "utc_day outside active window"),
                false,
            ));
        }
        let used = ledger
            .free_transfers_used_today
            .get(&(*sender, *utc_day))
            .copied()
            .unwrap_or(0);
        if *slot_index != used || used >= FREE_TRANSFERS_PER_DAY {
            return Ok((
                reject(
                    ledger,
                    *tx_id,
                    "all 3 free transfers used today; pay the normal fee",
                ),
                false,
            ));
        }
        if let Err(reason) = ledger.check_deposit_filter_allowed(sender, recipient, *amount) {
            return Ok((reject(ledger, *tx_id, reason), false));
        }
        let Some(s_cur) = ledger.pockets.get(sender).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *tx_id, "sender Pocket not found"), false));
        };
        if s_cur.bits() < FREE_TRANSFER_MIN_BALANCE_BITS {
            return Ok((
                reject(
                    ledger,
                    *tx_id,
                    "free transfers need a Pocket balance of >= 1.000000 XCR",
                ),
                false,
            ));
        }
        let Some(s_new) = s_cur.checked_sub(*amount) else {
            return Ok((reject(ledger, *tx_id, "insufficient sender balance"), false));
        };
        let pocket_updates = if sender == recipient {
            vec![(*sender, s_cur)]
        } else {
            let Some(r_cur) = ledger.pockets.get(recipient).map(|p| p.state.balance) else {
                return Ok((reject(ledger, *tx_id, "recipient Pocket not found"), false));
            };
            let Some(r_new) = r_cur.checked_add(*amount) else {
                return Ok((reject(ledger, *tx_id, "recipient overflow"), false));
            };
            vec![(*sender, s_new), (*recipient, r_new)]
        };
        ledger.append_nosync(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: *tx_id,
            oracle_report: None,
            free_slot: Some((*sender, *utc_day, used + 1)),
            pocket_updates,
            fee_burned: Amount::ZERO,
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
                    "settled {} with ∀ 0.000000 XCR fee (free transfer {}/{FREE_TRANSFERS_PER_DAY})",
                    amount.format_symbolic(),
                    used + 1
                ),
            },
            true,
        ))
    }
}

fn handle_create_held_payment(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::CreateHeldPayment {
        claim_id,
        sender,
        sender_pubkey,
        recipient,
        amount,
        expiry_unix,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(claim_id) {
            return Ok((
                already_ok(ledger, *claim_id, *amount, "held payment recorded"),
                false,
            ));
        }
        let expected =
            held_payment_create_digest(sender, recipient, *amount, *expiry_unix, *fee, salt);
        if expected != *claim_id
            || !verify_gift_or_burn_sig(sender_pubkey, sender, claim_id, sig65)
            || amount.is_zero()
            || *fee < min_fee
        {
            return Ok((
                reject(ledger, *claim_id, "invalid CreateHeldPayment signature"),
                false,
            ));
        }
        let Some(tot) = amount.checked_add(*fee) else {
            return Ok((reject(ledger, *claim_id, "overflow"), false));
        };
        let Some(s_cur) = ledger.pockets.get(sender).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *claim_id, "sender Pocket not found"), false));
        };
        let Some(s_new) = s_cur.checked_sub(tot) else {
            return Ok((
                reject(ledger, *claim_id, "insufficient sender balance"),
                false,
            ));
        };
        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: *claim_id,
            held_payment: Some(StoredHeldPayment {
                claim_id: *claim_id,
                sender: *sender,
                recipient: *recipient,
                amount: *amount,
                expiry_unix: *expiry_unix,
                closed: false,
            }),
            drop_entry: None,
            auto_onboard_pocket: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            pocket_updates: vec![(*sender, s_new)],
            total_burned_delta: fs.burned,
        })?;
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *claim_id,
                amount: *amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "locked {} HeldPayment for {} (unregistered onboarding ready)",
                    amount.format_symbolic(),
                    recipient.short_hex()
                ),
            },
            true,
        ))
    }
}

fn handle_claim_or_reclaim_held_payment(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::ClaimOrReclaimHeldPayment {
        claim_id,
        actor,
        actor_pubkey,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        let sweep_tx = held_payment_claim_digest(claim_id, actor);
        if ledger.spent_nullifiers.contains(&sweep_tx) {
            return Ok((
                already_ok(ledger, sweep_tx, Amount::ZERO, "held payment claimed"),
                false,
            ));
        }
        if !verify_gift_or_burn_sig(actor_pubkey, actor, &sweep_tx, sig65) {
            return Ok((reject(ledger, sweep_tx, "invalid sweep signature"), false));
        }
        let Some(mut cl) = ledger.held_payments.get(claim_id).cloned() else {
            return Ok((reject(ledger, *claim_id, "HeldPayment not found"), false));
        };
        if cl.closed {
            return Ok((
                reject(ledger, *claim_id, "HeldPayment already closed"),
                false,
            ));
        }
        let amt = cl.amount;
        let (onboard, pocket_updates, label) = if *actor == cl.recipient {
            if let Some(sp) = ledger.pockets.get(actor) {
                let Some(nb) = sp.state.balance.checked_add(amt) else {
                    return Ok((reject(ledger, *claim_id, "overflow"), false));
                };
                (None, vec![(*actor, nb)], "swept into existing Pocket")
            } else {
                let st = PocketState::new(amt, Amount::from_credits(25).unwrap());
                (
                    Some((*actor, *actor_pubkey, st)),
                    Vec::new(),
                    "auto-created & funded brand-new Pocket in 1-RTT",
                )
            }
        } else if *actor == cl.sender && (from_p2p_gossip || now_unix >= cl.expiry_unix) {
            let s_cur = ledger
                .pockets
                .get(actor)
                .map(|p| p.state.balance)
                .unwrap_or(Amount::ZERO);
            (
                None,
                vec![(*actor, s_cur.saturating_add(amt))],
                "expired unclaimed balance refunded to sender",
            )
        } else {
            return Ok((
                reject(
                    ledger,
                    *claim_id,
                    "unauthorized sweep or expiry not yet reached",
                ),
                false,
            ));
        };
        cl.closed = true;
        ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: sweep_tx,
            held_payment: Some(cl),
            drop_entry: None,
            auto_onboard_pocket: onboard,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            pocket_updates,
            total_burned_delta: Amount::ZERO,
        })?;
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *claim_id,
                amount: amt,
                new_state_root: ledger.state_merkle_root(),
                message: format!("{} ({label})", amt.format_symbolic()),
            },
            true,
        ))
    }
}

fn handle_create_drop(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::CreateDrop {
        drop_id,
        creator,
        creator_pubkey,
        each_amount,
        max_claims,
        secret_hash,
        expiry_unix,
        fee,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(drop_id) {
            return Ok((
                already_ok(ledger, *drop_id, *each_amount, "drop recorded"),
                false,
            ));
        }
        let expected = drop_create_digest(
            creator,
            *each_amount,
            *max_claims,
            secret_hash,
            *expiry_unix,
            *fee,
        );
        if expected != *drop_id
            || !verify_gift_or_burn_sig(creator_pubkey, creator, drop_id, sig65)
            || each_amount.is_zero()
            || !(1..=100).contains(max_claims)
            || *fee < min_fee
        {
            return Ok((reject(ledger, *drop_id, "invalid CreateDrop"), false));
        }
        let Some(total_pool_bits) = each_amount.bits().checked_mul(*max_claims as u64) else {
            return Ok((reject(ledger, *drop_id, "drop amount overflow"), false));
        };
        let pool_amt = Amount::from_bits(total_pool_bits);
        let Some(tot) = pool_amt.checked_add(*fee) else {
            return Ok((reject(ledger, *drop_id, "overflow"), false));
        };
        let Some(c_cur) = ledger.pockets.get(creator).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *drop_id, "creator Pocket not found"), false));
        };
        let Some(c_new) = c_cur.checked_sub(tot) else {
            return Ok((
                reject(ledger, *drop_id, "insufficient creator balance"),
                false,
            ));
        };
        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: *drop_id,
            held_payment: None,
            drop_entry: Some(StoredDrop {
                drop_id: *drop_id,
                creator: *creator,
                each_amount: *each_amount,
                remaining_claims: *max_claims,
                secret_hash: *secret_hash,
                expiry_unix: *expiry_unix,
                claimants: Vec::new(),
            }),
            auto_onboard_pocket: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            pocket_updates: vec![(*creator, c_new)],
            total_burned_delta: fs.burned,
        })?;
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *drop_id,
                amount: pool_amt,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "funded drop ({max_claims} claims x {} = {})",
                    each_amount.format_symbolic(),
                    pool_amt.format_symbolic()
                ),
            },
            true,
        ))
    }
}

fn handle_claim_or_reclaim_drop(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::ClaimOrReclaimDrop {
        drop_id,
        actor,
        actor_pubkey,
        drop_secret,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        let claim_tx = domain_hash(
            "XCR.DROP.CLAIM_TX.V1",
            &[drop_id.as_bytes(), actor.as_bytes()],
        );
        if ledger.spent_nullifiers.contains(&claim_tx) {
            return Ok((
                already_ok(ledger, claim_tx, Amount::ZERO, "drop claimed"),
                false,
            ));
        }
        if actor_pubkey.to_address() != *actor {
            return Ok((reject(ledger, claim_tx, "actor pubkey mismatch"), false));
        }
        let Some(mut rp) = ledger.drops.get(drop_id).cloned() else {
            return Ok((reject(ledger, *drop_id, "drop not found or empty"), false));
        };
        if rp.remaining_claims == 0 {
            return Ok((reject(ledger, *drop_id, "drop fully claimed"), false));
        }
        let (payout, onboard, pocket_updates, msg) =
            if drop_secret_hash(drop_secret) == rp.secret_hash {
                if rp.claimants.contains(actor) {
                    return Ok((
                        reject(ledger, *drop_id, "Pocket already claimed this drop"),
                        false,
                    ));
                }
                let each = rp.each_amount;
                rp.remaining_claims -= 1;
                rp.claimants.push(*actor);
                let rem = rp.remaining_claims;
                if let Some(sp) = ledger.pockets.get(actor) {
                    (
                        each,
                        None,
                        vec![(*actor, sp.state.balance.saturating_add(each))],
                        format!(
                            "claimed {} from drop ({rem} claims remaining)",
                            each.format_symbolic()
                        ),
                    )
                } else {
                    let st = PocketState::new(each, Amount::from_credits(25).unwrap());
                    (
                        each,
                        Some((*actor, *actor_pubkey, st)),
                        Vec::new(),
                        format!(
                            "auto-onboarded Pocket & claimed {} ({rem} claims remaining)",
                            each.format_symbolic()
                        ),
                    )
                }
            } else if *actor == rp.creator && (from_p2p_gossip || now_unix >= rp.expiry_unix) {
                let refund = Amount::from_bits(
                    rp.each_amount
                        .bits()
                        .saturating_mul(rp.remaining_claims as u64),
                );
                rp.remaining_claims = 0;
                let cur = ledger
                    .pockets
                    .get(actor)
                    .map(|p| p.state.balance)
                    .unwrap_or(Amount::ZERO);
                (
                    refund,
                    None,
                    vec![(*actor, cur.saturating_add(refund))],
                    format!(
                        "reclaimed {} left in expired drop",
                        refund.format_symbolic()
                    ),
                )
            } else {
                return Ok((reject(ledger, *drop_id, "invalid drop secret"), false));
            };

        ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: claim_tx,
            held_payment: None,
            drop_entry: Some(rp),
            auto_onboard_pocket: onboard,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            pocket_updates,
            total_burned_delta: Amount::ZERO,
        })?;
        if !from_p2p_gossip {
            ledger.flush_wal()?;
        }
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *drop_id,
                amount: payout,
                new_state_root: ledger.state_merkle_root(),
                message: msg,
            },
            true,
        ))
    }
}

fn handle_burn_with_receipt(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::BurnWithReceipt {
        burn_id,
        burner,
        burner_pubkey,
        asset_id,
        amount_bits_or_units,
        memo,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(burn_id) {
            return Ok((
                already_ok(ledger, *burn_id, Amount::ZERO, "burn recorded"),
                false,
            ));
        }
        let expected =
            burn_receipt_digest(burner, asset_id.as_ref(), *amount_bits_or_units, memo, salt);
        if expected != *burn_id
            || !verify_gift_or_burn_sig(burner_pubkey, burner, burn_id, sig65)
            || *amount_bits_or_units == 0
            || memo.len() > 48
            || *fee < min_fee
        {
            return Ok((
                reject(ledger, *burn_id, "invalid BurnReceipt signature"),
                false,
            ));
        }
        let Some(b_cur) = ledger.pockets.get(burner).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *burn_id, "burner Pocket not found"), false));
        };
        let fs = FeeSplit::compute(*fee);

        if let Some(aid) = asset_id {
            let Some(na) = ledger.tokens.get(aid) else {
                return Ok((reject(ledger, *burn_id, "token not found"), false));
            };
            let cur_u = ledger
                .asset_balances
                .get(&(*burner, *aid))
                .copied()
                .unwrap_or(0);
            if cur_u < *amount_bits_or_units || na.total_supply < *amount_bits_or_units {
                return Ok((reject(ledger, *burn_id, "insufficient asset units"), false));
            }
            let Some(b_new) = b_cur.checked_sub(*fee) else {
                return Ok((reject(ledger, *burn_id, "insufficient XCR for fee"), false));
            };
            let ticker = na.ticker.clone();
            let new_sup = na.total_supply - *amount_bits_or_units;
            *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
            ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
                tx_id: *burn_id,
                held_payment: None,
                drop_entry: None,
                auto_onboard_pocket: None,
                asset_supply_update: Some((*aid, new_sup)),
                asset_updates: vec![(*burner, *aid, cur_u - *amount_bits_or_units)],
                pocket_updates: vec![(*burner, b_new)],
                total_burned_delta: fs.burned,
            })?;
            if !from_p2p_gossip {
                ledger.flush_wal()?;
            }
            Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *burn_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: format!(
                        "burn receipt: destroyed {} `{ticker}` (new supply={new_sup}, memo=\"{memo}\")",
                        amount_bits_or_units
                    ),
                },
                true,
            ))
        } else {
            let burn_amt = Amount::from_bits(*amount_bits_or_units);
            let Some(tot) = burn_amt.checked_add(*fee) else {
                return Ok((reject(ledger, *burn_id, "overflow"), false));
            };
            let Some(b_new) = b_cur.checked_sub(tot) else {
                return Ok((reject(ledger, *burn_id, "insufficient XCR to burn"), false));
            };
            let Some(burned_delta) = burn_amt.checked_add(fs.burned) else {
                return Ok((reject(ledger, *burn_id, "burn delta overflow"), false));
            };
            *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
            ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
                tx_id: *burn_id,
                held_payment: None,
                drop_entry: None,
                auto_onboard_pocket: None,
                asset_supply_update: None,
                asset_updates: Vec::new(),
                pocket_updates: vec![(*burner, b_new)],
                total_burned_delta: burned_delta,
            })?;
            if !from_p2p_gossip {
                ledger.flush_wal()?;
            }
            Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *burn_id,
                    amount: burn_amt,
                    new_state_root: ledger.state_merkle_root(),
                    message: format!(
                        "burn receipt: permanently burned {} (memo=\"{memo}\")",
                        burn_amt.format_symbolic()
                    ),
                },
                true,
            ))
        }
    }
}

fn handle_bind_or_use_restricted_key(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        min_fee,
        polls_enabled,
        ..
    } = *ctx;
    let NodeRpcRequest::BindOrUseRestrictedKey {
        is_execute,
        tx_id,
        owner,
        actor_pubkey,
        proxy_pubkey,
        role,
        target_id,
        vote_choice_or_side,
        units,
        price_bits,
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
                already_ok(
                    ledger,
                    *tx_id,
                    Amount::ZERO,
                    "restricted key action recorded",
                ),
                false,
            ));
        }
        if !*is_execute {
            let expected = restricted_key_bind_digest(owner, proxy_pubkey, *role, salt);
            if actor_pubkey.to_address() != *owner
                || *role > KEY_ROLE_TRADE_ONLY
                || expected != *tx_id
                || !verify_restricted_key_sig(actor_pubkey, tx_id, sig65)
                || *fee < min_fee
            {
                return Ok((
                    reject(ledger, *tx_id, "invalid RestrictedKey bind signature"),
                    false,
                ));
            }
            let Some(o_cur) = ledger.pockets.get(owner).map(|p| p.state.balance) else {
                return Ok((reject(ledger, *tx_id, "owner Pocket not found"), false));
            };
            let Some(o_new) = o_cur.checked_sub(*fee) else {
                return Ok((
                    reject(ledger, *tx_id, "insufficient owner XCR for fee"),
                    false,
                ));
            };
            let fs = FeeSplit::compute(*fee);
            *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
            let role_name = match *role {
                0 => "Revoked",
                KEY_ROLE_POLL_ONLY => "PollOnly (0 withdrawal power)",
                _ => "TradeOnly (0 withdrawal power)",
            };
            ledger.append_nosync(WalRecord::UpsertRestrictedKey {
                tx_id: *tx_id,
                proxy_bind: Some((*owner, *proxy_pubkey, *role)),
                poll: None,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                pocket_updates: vec![(*owner, o_new)],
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
                        "bound RestrictedKey {} -> {role_name}",
                        proxy_pubkey.to_address().short_hex()
                    ),
                },
                true,
            ))
        } else {
            let delegate = actor_pubkey.to_address();
            let Some(&(bound_pk, bound_role)) = ledger.role_proxies.get(&(*owner, delegate)) else {
                return Ok((
                    reject(ledger, *tx_id, "no active RestrictedKey bound for delegate"),
                    false,
                ));
            };
            let expected = restricted_key_use_digest(
                owner,
                *role,
                target_id,
                *vote_choice_or_side,
                *units,
                *price_bits,
                salt,
            );
            if bound_pk != *actor_pubkey
                || bound_role != *role
                || expected != *tx_id
                || !verify_restricted_key_sig(actor_pubkey, tx_id, sig65)
            {
                return Ok((
                    reject(
                        ledger,
                        *tx_id,
                        "RestrictedKey role mismatch or invalid signature",
                    ),
                    false,
                ));
            }

            if *role == KEY_ROLE_POLL_ONLY {
                if !polls_enabled {
                    return Ok((
                        reject(
                            ledger,
                            *tx_id,
                            crate::exchange_and_polls::POLLS_NOT_ON_THIS_NETWORK,
                        ),
                        false,
                    ));
                }
                if *vote_choice_or_side > 2 {
                    return Ok((reject(ledger, *tx_id, "invalid vote choice"), false));
                }
                let Some(mut prop) = ledger.polls.get(target_id).cloned() else {
                    return Ok((reject(ledger, *tx_id, "poll not found"), false));
                };
                prop.votes.retain(|(v, _)| v != owner);
                prop.votes.push((*owner, *vote_choice_or_side));
                ledger.append_nosync(WalRecord::UpsertRestrictedKey {
                    tx_id: *tx_id,
                    proxy_bind: None,
                    poll: Some(prop.clone()),
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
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
                        amount: Amount::ZERO,
                        new_state_root: ledger.state_merkle_root(),
                        message: format!(
                            "RestrictedKey[PollOnly] cast vote for {} on `{}` (0 withdrawal)",
                            owner.short_hex(),
                            prop.title
                        ),
                    },
                    true,
                ))
            } else if *role == KEY_ROLE_TRADE_ONLY {
                if *units == 0
                    || *price_bits == 0
                    || *fee < min_fee
                    || !ledger.tokens.contains_key(target_id)
                {
                    return Ok((
                        reject(ledger, *tx_id, "invalid restricted-key order"),
                        false,
                    ));
                }
                let is_sell = *vote_choice_or_side != 0;
                let Some(o_cur) = ledger.pockets.get(owner).map(|p| p.state.balance) else {
                    return Ok((reject(ledger, *tx_id, "owner Pocket not found"), false));
                };
                let max_seq = ledger.max_order_seq;
                let (escrow_xcr, pocket_new, asset_updates) = if is_sell {
                    let cur_u = ledger
                        .asset_balances
                        .get(&(*owner, *target_id))
                        .copied()
                        .unwrap_or(0);
                    if cur_u < *units {
                        return Ok((reject(ledger, *tx_id, "insufficient owner asset"), false));
                    }
                    let Some(nb) = o_cur.checked_sub(*fee) else {
                        return Ok((reject(ledger, *tx_id, "insufficient owner XCR fee"), false));
                    };
                    (Amount::ZERO, nb, vec![(*owner, *target_id, cur_u - *units)])
                } else {
                    let Some(q) = LimitOrder::checked_quote_bits(*units, *price_bits) else {
                        return Ok((reject(ledger, *tx_id, "order quote overflow"), false));
                    };
                    let esc = Amount::from_bits(q);
                    let Some(tot) = esc.checked_add(*fee) else {
                        return Ok((reject(ledger, *tx_id, "overflow"), false));
                    };
                    let Some(nb) = o_cur.checked_sub(tot) else {
                        return Ok((reject(ledger, *tx_id, "insufficient owner XCR"), false));
                    };
                    (esc, nb, Vec::new())
                };
                let ord = StoredOrder {
                    order_id: *tx_id,
                    seq_priority: max_seq + 1,
                    maker: *owner,
                    asset_id: *target_id,
                    is_sell_asset: is_sell,
                    remaining_units: *units,
                    price_bits_per_unit: *price_bits,
                    escrowed_xcr: escrow_xcr,
                    closed: false,
                };
                let fs = FeeSplit::compute(*fee);
                *unsettled_fee_bits =
                    unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
                ledger.append_nosync(WalRecord::UpsertRestrictedKey {
                    tx_id: *tx_id,
                    proxy_bind: None,
                    poll: None,
                    order_updates: vec![ord],
                    asset_updates,
                    pocket_updates: vec![(*owner, pocket_new)],
                    fee_burned: fs.burned,
                })?;
                if !from_p2p_gossip {
                    ledger.flush_wal()?;
                }
                Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *tx_id,
                        amount: escrow_xcr,
                        new_state_root: ledger.state_merkle_root(),
                        message: format!(
                            "RestrictedKey[TradeOnly] posted order strictly for owner {} (0 external withdrawal)",
                            owner.short_hex()
                        ),
                    },
                    true,
                ))
            } else {
                Ok((
                    reject(ledger, *tx_id, "unsupported restricted key role"),
                    false,
                ))
            }
        }
    }
}

type OrderbookBuyQuote = (u64, u64, Vec<StoredOrder>, Vec<(Address, u64)>);
type OrderbookSellQuote = (u64, u64, Vec<StoredOrder>, Vec<(Address, u64)>);

fn quote_orderbook_buy(
    ledger: &PersistentLedger,
    asset_id: &Hash32,
    mut rem_budget_bits: u64,
) -> OrderbookBuyQuote {
    let mut ask_keys: Vec<(u64, u64, Hash32)> = ledger
        .book_orders
        .values()
        .filter(|o| {
            !o.closed
                && o.is_sell_asset
                && o.asset_id == *asset_id
                && o.remaining_units > 0
                && o.price_bits_per_unit > 0
        })
        .map(|o| (o.price_bits_per_unit, o.seq_priority, o.order_id))
        .collect();
    ask_keys.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut bought = 0u64;
    let mut spent = 0u64;
    let mut touched = Vec::new();
    let mut maker_credits = Vec::new();
    for (price, _, oid) in ask_keys {
        let affordable = rem_budget_bits / price;
        if affordable == 0 {
            break;
        }
        let base_ask = &ledger.book_orders[&oid];
        let fill = base_ask.remaining_units.min(affordable);
        let Some(cost) = LimitOrder::checked_quote_bits(fill, price) else {
            break;
        };
        let mut ask = base_ask.clone();
        ask.remaining_units -= fill;
        if ask.remaining_units == 0 {
            ask.closed = true;
        }
        maker_credits.push((ask.maker, cost));
        touched.push(ask);
        bought += fill;
        spent += cost;
        rem_budget_bits -= cost;
    }
    (bought, spent, touched, maker_credits)
}

fn quote_orderbook_sell(
    ledger: &PersistentLedger,
    asset_id: &Hash32,
    mut rem_units: u64,
) -> OrderbookSellQuote {
    let mut bid_keys: Vec<(u64, u64, Hash32)> = ledger
        .book_orders
        .values()
        .filter(|o| {
            !o.closed && !o.is_sell_asset && o.asset_id == *asset_id && o.remaining_units > 0
        })
        .map(|o| (o.price_bits_per_unit, o.seq_priority, o.order_id))
        .collect();
    bid_keys.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut sold = 0u64;
    let mut out_bits = 0u64;
    let mut touched = Vec::new();
    let mut maker_assets = Vec::new();
    for (price, _, oid) in bid_keys {
        if rem_units == 0 {
            break;
        }
        let base_bid = &ledger.book_orders[&oid];
        let fill = rem_units.min(base_bid.remaining_units);
        let Some(proceeds) = LimitOrder::checked_quote_bits(fill, price) else {
            break;
        };
        let Some(new_esc) = base_bid
            .escrowed_xcr
            .checked_sub(Amount::from_bits(proceeds))
        else {
            break;
        };
        let mut bid = base_bid.clone();
        bid.remaining_units -= fill;
        bid.escrowed_xcr = new_esc;
        if bid.remaining_units == 0 {
            bid.closed = true;
        }
        maker_assets.push((bid.maker, fill));
        touched.push(bid);
        rem_units -= fill;
        sold += fill;
        out_bits += proceeds;
    }
    (sold, out_bits, touched, maker_assets)
}

fn already_ok(ledger: &PersistentLedger, id: Hash32, amt: Amount, msg: &str) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted: true,
        contract_id: id,
        amount: amt,
        new_state_root: ledger.state_merkle_root(),
        message: msg.to_owned(),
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

    use xcr_sdk::{
        ShieldedNoteOutput, ShieldedViewingKey, TokenIssue, decode_drop_uri, sign_best_price_swap,
        sign_burn_receipt, sign_drop_create, sign_free_transfer, sign_held_payment_claim,
        sign_held_payment_create, sign_local_currency_payment, sign_poll_create,
        sign_pool_liquidity, sign_price_report, sign_restricted_key_bind, sign_restricted_key_use,
        sign_shield_deposit,
    };

    #[test]
    fn all_six_features_preserve_exact_supply_prune_cleanly_and_survive_wal_checkpoint() {
        let dir = env::temp_dir().join(format!("xcr_pools_onboarding_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wal_path = dir.join("pools_onboarding.wal");

        let alice_seed = [0x11; 32];
        let bob_seed = [0x22; 32];
        let carol_unregistered_seed = [0x33; 32];
        let proxy_hot_seed = [0x44; 32];
        let rep3_seed = [0x55; 32];

        let akp = xcr_sdk::pocket_keypair(&alice_seed);
        let bkp = xcr_sdk::pocket_keypair(&bob_seed);
        let ckp = xcr_sdk::pocket_keypair(&carol_unregistered_seed);
        let pkp = xcr_sdk::pocket_keypair(&proxy_hot_seed);
        let r3kp = xcr_sdk::pocket_keypair(&rep3_seed);

        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        let total_minted = Amount::from_credits(300).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: xcr_types::EpochId(1),
                minted_emission: total_minted,
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        for (kp, credits) in [(&akp, 150u64), (&bkp, 100u64), (&r3kp, 50u64)] {
            ledger
                .append(WalRecord::UpsertPocket {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: PocketState::new(
                        Amount::from_credits(credits).unwrap(),
                        Amount::from_credits(200).unwrap(),
                    ),
                })
                .unwrap();
        }
        let initial_accounted = ledger.total_live_accounted_bits();
        assert_eq!(initial_accounted, total_minted.bits() as u128);

        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let mut unsettled_fees = 0i64;
        let mut endurance_bits = 0u128;
        let mut swap_offers = BTreeMap::new();
        let fs_one = FeeSplit::compute(fee);

        // --------------------------------------------------------------------
        // Feature 1: original private pool deposit + 1-of-2 MLSAG RingCT transfer
        // --------------------------------------------------------------------
        let (_avs, _ass, alice_vk) = ShieldedViewingKey::from_master_seed(&alice_seed);
        let (_bvs, bob_spend_sc, bob_vk) = ShieldedViewingKey::from_master_seed(&bob_seed);

        let (decoy_note, _, _) = ShieldedNoteOutput::create(
            &alice_vk.view_pubkey,
            &alice_vk.spend_pubkey,
            Amount::from_credits(8).unwrap(),
            &[1u8; 32],
        )
        .unwrap();
        let (d_addr, d_pk, d_tx, d_sig) = sign_shield_deposit(
            &alice_seed,
            &decoy_note.note_id,
            Amount::from_credits(8).unwrap(),
            fee,
        );
        let (_, m) = execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::ShieldDeposit {
                tx_id: d_tx,
                depositor: d_addr,
                depositor_pubkey: d_pk,
                amount: Amount::from_credits(8).unwrap(),
                fee,
                note: (
                    decoy_note.note_id,
                    decoy_note.one_time_pub,
                    decoy_note.pedersen_commit,
                    decoy_note.ephemeral_pub,
                    decoy_note.view_tag,
                    decoy_note.encrypted_payload,
                ),
                sig65: d_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(m);
        endurance_bits += fs_one.endurance_deposit.bits() as u128;

        let (bob_note, _, _) = ShieldedNoteOutput::create(
            &bob_vk.view_pubkey,
            &bob_vk.spend_pubkey,
            Amount::from_credits(10).unwrap(),
            &[2u8; 32],
        )
        .unwrap();
        let (d2_addr, d2_pk, d2_tx, d2_sig) = sign_shield_deposit(
            &alice_seed,
            &bob_note.note_id,
            Amount::from_credits(10).unwrap(),
            fee,
        );
        execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::ShieldDeposit {
                tx_id: d2_tx,
                depositor: d2_addr,
                depositor_pubkey: d2_pk,
                amount: Amount::from_credits(10).unwrap(),
                fee,
                note: (
                    bob_note.note_id,
                    bob_note.one_time_pub,
                    bob_note.pedersen_commit,
                    bob_note.ephemeral_pub,
                    bob_note.view_tag,
                    bob_note.encrypted_payload,
                ),
                sig65: d2_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        endurance_bits += fs_one.endurance_deposit.bits() as u128;

        // Bob scans with `xcrview1_` and spends inside a 1-of-2 RingCT (6 XCR change note + unshield 3.9995 XCR to Bob):
        let (scanned_amt, scanned_blind, kdf_sc) = bob_note.scan_with_view_key(&bob_vk).unwrap();
        assert_eq!(scanned_amt, Amount::from_credits(10).unwrap());
        let unshield_amt = Amount::from_credits(4).unwrap().checked_sub(fee).unwrap();
        let (change_note, change_blind, _) = ShieldedNoteOutput::create(
            &bob_vk.view_pubkey,
            &bob_vk.spend_pubkey,
            Amount::from_credits(6).unwrap(),
            &[3u8; 32],
        )
        .unwrap();
        let ring_indices = vec![0u32, 1u32];
        let ring_tx_id = shield_ring_transfer_digest(
            &ring_indices,
            Some(&change_note.note_id),
            Some(&bkp.address()),
            unshield_amt,
            fee,
        );
        let b = EdwardsPoint::basepoint_b();
        let target_c = EdwardsPoint::from_bytes(&change_note.pedersen_commit).unwrap()
            + (Scalar::from_u64(unshield_amt.bits() + fee.bits()) * &b);
        let ring_sig = RingCtSignature::sign(
            &ring_tx_id,
            &[
                (decoy_note.one_time_pub, decoy_note.pedersen_commit),
                (bob_note.one_time_pub, bob_note.pedersen_commit),
            ],
            1,
            bob_spend_sc + kdf_sc,
            scanned_blind - change_blind,
            &target_c,
            &[7u8; 32],
        )
        .unwrap();
        let (r_resp, rm) = execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::ShieldRingTransfer {
                tx_id: ring_tx_id,
                ring_indices: ring_indices.clone(),
                out_note: Some((
                    change_note.note_id,
                    change_note.one_time_pub,
                    change_note.pedersen_commit,
                    change_note.ephemeral_pub,
                    change_note.view_tag,
                    change_note.encrypted_payload,
                )),
                unshield_recipient: Some(bkp.address()),
                unshield_amount: unshield_amt,
                fee,
                ring_sig_bytes: ring_sig.to_bytes(),
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(rm, "RingCT failed: {r_resp:?}");
        endurance_bits += fs_one.endurance_deposit.bits() as u128;

        // --------------------------------------------------------------------
        // Feature 2: liquidity pool (`x * y = k`) and best-price swap
        // --------------------------------------------------------------------
        let asset = TokenIssue::sign_new(&alice_seed, "UNI27", 2_000, 0, fee, [10u8; 16]).unwrap();
        crate::contracts::execute_contract_rpc(
            &NodeRpcRequest::IssueToken {
                asset_id: asset.asset_id,
                issuer: asset.issuer,
                issuer_pubkey: asset.issuer_pubkey,
                ticker: asset.ticker,
                total_supply: asset.total_supply,
                decimals: asset.decimals,
                fee: asset.fee,
                salt: asset.salt,
                sig65: asset.sig65,
            },
            &mut ledger,
            &mut swap_offers,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        endurance_bits += fs_one.endurance_deposit.bits() as u128;

        let (lp_p, lp_pk, lp_tx, lp_sig) = sign_pool_liquidity(
            &alice_seed,
            false,
            &asset.asset_id,
            Amount::from_credits(20).unwrap(),
            1_000,
            fee,
            [11u8; 16],
        )
        .unwrap();
        let (_, am) = execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::PoolLiquidity {
                is_remove: false,
                tx_id: lp_tx,
                provider: lp_p,
                provider_pubkey: lp_pk,
                asset_id: asset.asset_id,
                xcr_amount: Amount::from_credits(20).unwrap(),
                asset_units_or_lp_shares: 1_000,
                fee,
                salt: [11u8; 16],
                sig65: lp_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(am);
        endurance_bits += fs_one.endurance_deposit.bits() as u128;

        let (sw_t, sw_pk, sw_tx, sw_sig) = sign_best_price_swap(
            &bob_seed,
            &asset.asset_id,
            true,
            2_000_000,
            80,
            fee,
            [12u8; 16],
        )
        .unwrap();
        let (sw_resp, swm) = execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::BestPriceSwap {
                tx_id: sw_tx,
                trader: sw_t,
                trader_pubkey: sw_pk,
                asset_id: asset.asset_id,
                is_buy_asset: true,
                amount_in_bits_or_units: 2_000_000,
                min_out_units_or_bits: 80,
                fee,
                salt: [12u8; 16],
                sig65: sw_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(swm, "{sw_resp:?}");
        endurance_bits += fs_one.endurance_deposit.bits() as u128;

        // --------------------------------------------------------------------
        // Feature 3: reference price from 3 reporters (one an outlier) and a local-currency payment
        // --------------------------------------------------------------------
        for (seed, price) in [
            (&alice_seed, 2_500_000u64),
            (&bob_seed, 2_500_000u64),
            (&rep3_seed, 999_000_000u64), // Byzantine outlier trimmed!
        ] {
            let (rep, rpk, rtx, rsig) =
                sign_price_report(seed, "USD/XCR", price, 1_800_000_000).unwrap();
            let (_, om) = execute_pools_and_onboarding_rpc(
                &NodeRpcRequest::SubmitPriceReport {
                    tx_id: rtx,
                    reporter: rep,
                    reporter_pubkey: rpk,
                    feed_id: "USD/XCR".to_owned(),
                    price_micros: price,
                    timestamp_unix: 1_800_000_000,
                    sig65: rsig,
                },
                &mut ledger,
                &mut unsettled_fees,
                false,
            )
            .unwrap();
            assert!(om);
        }
        // Pay $5.00 USD (500 cents) @ $2.50/XCR = 2.000000 XCR:
        let (fp, fpk, ftx, fsig) = sign_local_currency_payment(
            &bob_seed,
            &akp.address(),
            "USD/XCR",
            500,
            Amount::from_credits(3).unwrap(),
            fee,
            [13u8; 16],
        )
        .unwrap();
        let (_, fm) = execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::LocalCurrencyPayment {
                tx_id: ftx,
                payer: fp,
                payer_pubkey: fpk,
                recipient: akp.address(),
                feed_id: "USD/XCR".to_owned(),
                fiat_cents: 500,
                max_xcr_spend: Amount::from_credits(3).unwrap(),
                fee,
                salt: [13u8; 16],
                sig65: fsig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(fm);
        endurance_bits += fs_one.endurance_deposit.bits() as u128;

        // --------------------------------------------------------------------
        // Feature 4: free daily transfers (`0` fee)
        // --------------------------------------------------------------------
        let cur_day = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            / 86_400;
        let (bw_s, bw_pk, bw_tx, bw_sig) = sign_free_transfer(
            &alice_seed,
            &bkp.address(),
            cur_day,
            0,
            Amount::from_credits(1).unwrap(),
        )
        .unwrap();
        let (_, bwm) = execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::FreeDailyTransfer {
                tx_id: bw_tx,
                sender: bw_s,
                sender_pubkey: bw_pk,
                recipient: bkp.address(),
                utc_day: cur_day,
                slot_index: 0,
                amount: Amount::from_credits(1).unwrap(),
                sig65: bw_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(bwm); // 0 fee!

        // --------------------------------------------------------------------
        // Feature 5: held payment (Carol is not registered yet), drop and burn receipt
        // --------------------------------------------------------------------
        assert!(!ledger.pockets.contains_key(&ckp.address()));
        let (cl_s, cl_pk, cl_id, cl_sig) = sign_held_payment_create(
            &alice_seed,
            &ckp.address(),
            Amount::from_credits(5).unwrap(),
            1_999_999_999,
            fee,
            [14u8; 16],
        )
        .unwrap();
        execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::CreateHeldPayment {
                claim_id: cl_id,
                sender: cl_s,
                sender_pubkey: cl_pk,
                recipient: ckp.address(),
                amount: Amount::from_credits(5).unwrap(),
                expiry_unix: 1_999_999_999,
                fee,
                salt: [14u8; 16],
                sig65: cl_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        endurance_bits += fs_one.endurance_deposit.bits() as u128;

        let (sw_c, sw_cpk, _, sw_csig) = sign_held_payment_claim(&carol_unregistered_seed, &cl_id);
        let (_, csm) = execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::ClaimOrReclaimHeldPayment {
                claim_id: cl_id,
                actor: sw_c,
                actor_pubkey: sw_cpk,
                sig65: sw_csig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(csm);
        assert_eq!(
            ledger.pockets[&ckp.address()].state.balance,
            Amount::from_credits(5).unwrap()
        );

        let (rp_c, rp_pk, rp_id, rp_sh, rp_uri, rp_sig) = sign_drop_create(
            &alice_seed,
            Amount::from_credits(2).unwrap(),
            1,
            [0x7a; 32],
            1_999_999_999,
            fee,
        )
        .unwrap();
        execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::CreateDrop {
                drop_id: rp_id,
                creator: rp_c,
                creator_pubkey: rp_pk,
                each_amount: Amount::from_credits(2).unwrap(),
                max_claims: 1,
                secret_hash: rp_sh,
                expiry_unix: 1_999_999_999,
                fee,
                sig65: rp_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        endurance_bits += fs_one.endurance_deposit.bits() as u128;

        let (_, decoded_sec) = decode_drop_uri(&rp_uri).unwrap();
        execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::ClaimOrReclaimDrop {
                drop_id: rp_id,
                actor: bkp.address(),
                actor_pubkey: bkp.public_key(),
                drop_secret: decoded_sec,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();

        let (bn_a, bn_pk, bn_id, bn_sig) =
            sign_burn_receipt(&alice_seed, None, 3_000_000, "Deflation Burn", [15u8; 16]).unwrap();
        execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::BurnWithReceipt {
                burn_id: bn_id,
                burner: bn_a,
                burner_pubkey: bn_pk,
                asset_id: None,
                amount_bits_or_units: 3_000_000,
                memo: "Deflation Burn".to_owned(),
                fee,
                salt: [15u8; 16],
                sig65: bn_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        endurance_bits += fs_one.endurance_deposit.bits() as u128;

        // --------------------------------------------------------------------
        // Feature 6: restricted key that can never withdraw (`PollOnly`)
        // --------------------------------------------------------------------
        let (pr_a, pr_pk, prop_id, pr_sig) = sign_poll_create(
            &alice_seed,
            "Relay Fee 600 Bits",
            "min_relay_fee_bits",
            600,
            1_999_999_999,
            [16u8; 16],
        )
        .unwrap();
        crate::exchange_and_polls::execute_exchange_and_polls_rpc(
            &NodeRpcRequest::PollAction {
                kind: 0,
                tx_id: prop_id,
                actor: pr_a,
                actor_pubkey: pr_pk,
                target_id: Hash32::ZERO,
                title: "Relay Fee 600 Bits".to_owned(),
                param_key: "min_relay_fee_bits".to_owned(),
                param_value: 600,
                deadline_unix: 1_999_999_999,
                choice: 0,
                salt: [16u8; 16],
                sig65: pr_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        endurance_bits += fs_one.endurance_deposit.bits() as u128;

        let (ow, ow_pk, bind_tx, bind_sig) = sign_restricted_key_bind(
            &alice_seed,
            &pkp.public_key(),
            KEY_ROLE_POLL_ONLY,
            [17u8; 16],
        )
        .unwrap();
        execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::BindOrUseRestrictedKey {
                is_execute: false,
                tx_id: bind_tx,
                owner: ow,
                actor_pubkey: ow_pk,
                proxy_pubkey: pkp.public_key(),
                role: KEY_ROLE_POLL_ONLY,
                target_id: Hash32::ZERO,
                vote_choice_or_side: 0,
                units: 0,
                price_bits: 0,
                fee,
                salt: [17u8; 16],
                sig65: bind_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        endurance_bits += fs_one.endurance_deposit.bits() as u128;

        let (ex_pk, ex_tx, ex_sig) = sign_restricted_key_use(
            &proxy_hot_seed,
            &akp.address(),
            KEY_ROLE_POLL_ONLY,
            &prop_id,
            1,
            0,
            0,
            [18u8; 16],
        );
        let (_, exm) = execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::BindOrUseRestrictedKey {
                is_execute: true,
                tx_id: ex_tx,
                owner: akp.address(),
                actor_pubkey: ex_pk,
                proxy_pubkey: ex_pk,
                role: KEY_ROLE_POLL_ONLY,
                target_id: prop_id,
                vote_choice_or_side: 1,
                units: 0,
                price_bits: 0,
                fee: Amount::ZERO,
                salt: [18u8; 16],
                sig65: ex_sig,
            },
            &mut ledger,
            &mut unsettled_fees,
            false,
        )
        .unwrap();
        assert!(exm);

        // Verify 100% mathematical bit conservation across all 6 features!
        let final_accounted = ledger.total_live_accounted_bits();
        assert_eq!(
            final_accounted
                + (ledger.total_burned.bits() as u128)
                + (unsettled_fees as u128)
                + endurance_bits,
            initial_accounted
        );

        // Verify flat-RAM pruning + WAL checkpoint replay preserve exact 256-bit state root!
        let root_before = ledger.state_merkle_root();
        let evicted = ledger.prune_closed_contracts(cur_day * 86_400 + 5_000, 3_600);
        assert!(evicted >= 2); // claimed held payment + emptied drop evicted
        assert!(ledger.held_payments.is_empty());
        assert!(ledger.drops.is_empty());
        assert_eq!(ledger.state_merkle_root(), root_before);

        ledger.compact_checkpoint().unwrap();
        drop(ledger);
        let reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.state_merkle_root(), root_before);
        assert_eq!(reopened.shielded_notes.len(), 3);

        let _ = fs::remove_dir_all(&dir);
    }
}
