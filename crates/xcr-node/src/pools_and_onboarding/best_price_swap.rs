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

//! A swap routed to whichever of the pool and the order book gives the better price.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_best_price_swap(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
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
            chain,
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
                let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
                crate::add_unsettled_fee(unsettled_fee_bits, &fs);
                ledger.append_nosync(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: Some(pool),
                    lp_updates: Vec::new(),
                    order_updates: Vec::new(),
                    asset_updates: vec![(*trader, *asset_id, trader_units.saturating_add(amm_out))],
                    pocket_updates: vec![(*trader, new_xcr)],
                    fee_burned: fs.burned,
                })?;
                ledger.flush_wal()?;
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
                    // A credit to a missing Pocket would vanish, so the trade does not run.
                    let Some(base) = p_map
                        .get(&maker)
                        .copied()
                        .or_else(|| ledger.pockets.get(&maker).map(|p| p.state.balance))
                    else {
                        return Ok((
                            reject(ledger, *tx_id, "a maker has no Pocket to be paid into"),
                            false,
                        ));
                    };
                    p_map.insert(maker, base.saturating_add(Amount::from_bits(credit_bits)));
                }
                let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
                crate::add_unsettled_fee(unsettled_fee_bits, &fs);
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
                ledger.flush_wal()?;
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
                let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
                crate::add_unsettled_fee(unsettled_fee_bits, &fs);
                ledger.append_nosync(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: Some(pool),
                    lp_updates: Vec::new(),
                    order_updates: Vec::new(),
                    asset_updates: vec![(*trader, *asset_id, trader_units - dx_units)],
                    pocket_updates: vec![(*trader, new_xcr)],
                    fee_burned: fs.burned,
                })?;
                ledger.flush_wal()?;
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
                let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
                crate::add_unsettled_fee(unsettled_fee_bits, &fs);
                ledger.append_nosync(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: None,
                    lp_updates: Vec::new(),
                    order_updates: ob_orders,
                    asset_updates: a_map.into_iter().map(|((o, a), u)| (o, a, u)).collect(),
                    pocket_updates: vec![(*trader, new_xcr)],
                    fee_burned: fs.burned,
                })?;
                ledger.flush_wal()?;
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
