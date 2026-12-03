// SPDX-License-Identifier: Apache-2.0

//! Restricted keys: binding a helper key to one role and acting with it.

use super::*;

pub(super) fn handle_bind_or_use_restricted_key(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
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
            let fee_bound = xcr_sdk::restricted_key_signing_digest(tx_id, *fee);
            let bind_sig_ok = verify_restricted_key_sig(actor_pubkey, &fee_bound, sig65)
                || (*fee == min_fee && verify_restricted_key_sig(actor_pubkey, tx_id, sig65));
            if actor_pubkey.to_address() != *owner
                || *role > KEY_ROLE_TRADE_ONLY
                || expected != *tx_id
                || !bind_sig_ok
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
            ledger.flush_wal()?;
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
            let fee_bound = xcr_sdk::restricted_key_signing_digest(tx_id, *fee);
            let legacy_fee_ok = (*role == KEY_ROLE_POLL_ONLY && fee.is_zero())
                || (*role == KEY_ROLE_TRADE_ONLY && *fee == min_fee);
            let use_sig_ok = verify_restricted_key_sig(actor_pubkey, &fee_bound, sig65)
                || (legacy_fee_ok && verify_restricted_key_sig(actor_pubkey, tx_id, sig65));
            if bound_pk != *actor_pubkey
                || bound_role != *role
                || expected != *tx_id
                || !use_sig_ok
                || (*role == KEY_ROLE_POLL_ONLY && !fee.is_zero())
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
                ledger.flush_wal()?;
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
                ledger.flush_wal()?;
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
