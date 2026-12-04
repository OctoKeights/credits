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

//! Restricted keys: binding a helper key to one role and acting with it.

use super::*;
use xcr_types::ChainDomain;

/// Why the first form of bind is refused for a trade-only key.
pub(super) const TRADE_KEY_NEEDS_LIMITS: &str = "a trade-only key must be bound with its limits: the token it may trade, its lowest sell \
     price, its highest buy price and its daily caps (`restricted-key-bind --role trade` with \
     `--asset`, `--min-sell-bits`, `--max-buy-bits`, `--max-units-day`, `--max-fee-bits` and \
     `--max-fee-bits-day`)";

/// Why a trade-only key with no band on record can place no order.
pub(super) const TRADE_KEY_HAS_NO_LIMITS: &str =
    "this trade-only key has no limits on record: its owner must bind it again with limits";

/// The owner binds a trade-only key with its band. One record lowers the owner's Pocket by the
/// fee and stores the key, the band and a fresh daily usage.
pub(super) fn handle_bind_trade_key(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::BindTradeKey {
        tx_id,
        owner,
        owner_pubkey,
        proxy_pubkey,
        band_bytes,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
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
    let Some(band) = TradeKeyBand::decode(band_bytes) else {
        return Ok((
            reject(ledger, *tx_id, "malformed trade-only key limits"),
            false,
        ));
    };
    if let Err(e) = verify_trade_key_bind(
        chain,
        owner,
        owner_pubkey,
        proxy_pubkey,
        &band,
        *fee,
        salt,
        tx_id,
        sig65,
    ) {
        return Ok((reject(ledger, *tx_id, &e.to_string()), false));
    }
    if *fee < min_fee {
        return Ok((
            reject(ledger, *tx_id, "the fee is below the network minimum"),
            false,
        ));
    }
    if !ledger.tokens.contains_key(&band.asset_id) {
        return Ok((
            reject(
                ledger,
                *tx_id,
                "the token this key may trade does not exist",
            ),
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
    let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &fs);
    ledger.append_nosync(WalRecord::UpsertTradeKey {
        tx_id: *tx_id,
        key: StoredTradeKey {
            owner: *owner,
            proxy_pubkey: *proxy_pubkey,
            band,
            usage: TradeKeyUsage::NONE,
            bind_id: *tx_id,
        },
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
                "bound RestrictedKey {} -> TradeOnly (0 withdrawal power): sells from {} bits a \
                 unit, buys up to {} bits a unit, {} units a day",
                proxy_pubkey.to_address().short_hex(),
                band.min_sell_price_bits,
                band.max_buy_price_bits,
                band.max_units_per_day
            ),
        },
        true,
    ))
}

pub(super) fn handle_bind_or_use_restricted_key(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        min_fee,
        polls_enabled,
        now_unix,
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
            // A trade-only key bound without limits could post any order for its owner: sell
            // the owner's tokens for nothing, buy at any price, pay any fee. It is bound only
            // with a band (`handle_bind_trade_key`).
            if *role == KEY_ROLE_TRADE_ONLY {
                return Ok((reject(ledger, *tx_id, TRADE_KEY_NEEDS_LIMITS), false));
            }
            let expected = restricted_key_bind_digest(chain, owner, proxy_pubkey, *role, salt);
            let fee_bound =
                xcr_contracts::restricted_keys::restricted_key_signing_digest(chain, tx_id, *fee);
            let bind_sig_ok = verify_restricted_key_sig(actor_pubkey, &fee_bound, sig65);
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
            let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
            crate::add_unsettled_fee(unsettled_fee_bits, &fs);
            let role_name = match *role {
                0 => "Revoked",
                KEY_ROLE_POLL_ONLY => "PollOnly (0 withdrawal power)",
                _ => "TradeOnly (0 withdrawal power)",
            };
            ledger.append_nosync(WalRecord::UpsertRestrictedKey {
                tx_id: *tx_id,
                proxy_bind: Some((*owner, *proxy_pubkey, *role, *tx_id)),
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
            let Some(&(bound_pk, bound_role, bind_id)) =
                ledger.role_proxies.get(&(*owner, delegate))
            else {
                return Ok((
                    reject(ledger, *tx_id, "no active RestrictedKey bound for delegate"),
                    false,
                ));
            };
            // The use commits to the bind in force: one signed under an earlier bind of this
            // key (before a revoke or a rebind) is another id and is refused.
            let expected = restricted_key_use_digest(
                chain,
                owner,
                &bind_id,
                *role,
                target_id,
                *vote_choice_or_side,
                *units,
                *price_bits,
                salt,
            );
            let fee_bound =
                xcr_contracts::restricted_keys::restricted_key_signing_digest(chain, tx_id, *fee);
            let use_sig_ok = verify_restricted_key_sig(actor_pubkey, &fee_bound, sig65);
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
                // The order must fit the band its owner bound the key with, fee and daily caps
                // included, judged at the seal's time. A key with no band on record (bound
                // before bands existed) can place no order.
                let Some(stored) = ledger.trade_key(owner, &delegate) else {
                    return Ok((reject(ledger, *tx_id, TRADE_KEY_HAS_NO_LIMITS), false));
                };
                let usage = match check_trade_key_order_with_caps(
                    &stored.band,
                    &stored.usage,
                    target_id,
                    is_sell,
                    *units,
                    *price_bits,
                    *fee,
                    now_unix,
                ) {
                    Ok(usage) => usage,
                    Err(e) => return Ok((reject(ledger, *tx_id, &e.to_string()), false)),
                };
                let key = StoredTradeKey {
                    usage,
                    ..stored.clone()
                };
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
                let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
                crate::add_unsettled_fee(unsettled_fee_bits, &fs);
                // One record: the order, what it took from the owner, and the key's usage
                // after it.
                ledger.append_nosync(WalRecord::UpsertTradeKey {
                    tx_id: *tx_id,
                    key,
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

/// The reply to [`NodeRpcRequest::GetRestrictedKey`]: the key in force for `owner` and
/// `delegate`, its band if it is a trade-only key with one, and what it has used of its
/// daily caps on the day of `now_unix` (nothing, if its last order was on an earlier day).
pub(super) fn restricted_key_info(
    ledger: &PersistentLedger,
    owner: &Address,
    delegate: &Address,
    now_unix: u64,
) -> NodeRpcResponse {
    let today = now_unix / xcr_contracts::restricted_keys::TRADE_KEY_DAY_SECS;
    let Some(&(pk, role, bind_id)) = ledger
        .role_proxies
        .get(&(*owner, *delegate))
        .filter(|(_, role, _)| *role > 0)
    else {
        return NodeRpcResponse::RestrictedKeyInfo {
            found: false,
            role: 0,
            proxy_pubkey: None,
            bind_id: Hash32::from_bytes([0; 32]),
            band_bytes: Vec::new(),
            day: today,
            units_today: 0,
            fee_bits_today: 0,
        };
    };
    let trade = ledger.trade_key(owner, delegate);
    let (units_today, fee_bits_today) = trade
        .filter(|k| k.usage.day == today)
        .map_or((0, 0), |k| (k.usage.units, k.usage.fee_bits));
    NodeRpcResponse::RestrictedKeyInfo {
        found: true,
        role,
        proxy_pubkey: Some(pk),
        bind_id,
        band_bytes: trade.map_or_else(Vec::new, |k| k.band.encode().to_vec()),
        day: today,
        units_today,
        fee_bits_today,
    }
}
