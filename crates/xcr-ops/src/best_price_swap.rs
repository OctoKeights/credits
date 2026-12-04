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

//! **Best-price swaps**: [`NodeRpcRequest::BestPriceSwap`] buys token units with coins, or sells
//! them for coins, through whichever of the token's liquidity pool and the order book's resting
//! orders gives more, and only if that is at least the trader's minimum. An order book fill
//! pays each maker in the same record.

use std::collections::BTreeMap;

use xcr_contracts::liquidity_pools::{best_price_swap_digest, pool_swap_out, verify_pool_sig_in};
use xcr_contracts::order_book::LimitOrder;
use xcr_state::{LedgerState, StoredOrder, WalRecord};
use xcr_types::{Address, Amount, ChainDomain, Hash32};
use xcr_wire::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// Runs a [`NodeRpcRequest::BestPriceSwap`].
pub fn swap(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let min_fee = ctx.min_fee;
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
        if state.spent_nullifiers.contains(tx_id) {
            return unchanged(state, *tx_id, Amount::ZERO, "best-price swap recorded");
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
            || !verify_pool_sig_in(state, trader_pubkey, trader, tx_id, sig65)
            || *fee < min_fee
            || *amount_in_bits_or_units == 0
            || !state.tokens.contains_key(asset_id)
        {
            return reject(state, *tx_id, "invalid BestPriceSwap signature");
        }
        let ticker = state.tokens[asset_id].ticker.clone();
        let Some(trader_xcr) = state.pockets.get(trader).map(|p| p.state.balance) else {
            return reject(state, *tx_id, "trader Pocket not found");
        };
        let trader_units = state
            .asset_balances
            .get(&(*trader, *asset_id))
            .copied()
            .unwrap_or(0);

        if *is_buy_asset {
            let dx_bits = *amount_in_bits_or_units;
            let Some(tot_xcr_needed) = Amount::from_bits(dx_bits).checked_add(*fee) else {
                return reject(state, *tx_id, "XCR input + fee overflow");
            };
            if trader_xcr < tot_xcr_needed {
                return reject(state, *tx_id, "insufficient trader XCR");
            }

            // 1) Quote the liquidity pool (`x * y = k`):
            let amm_out = state
                .liquidity_pools
                .get(asset_id)
                .and_then(|p| pool_swap_out(p.reserve_xcr.bits(), p.reserve_asset, dx_bits))
                .unwrap_or(0);

            // 2) Quote Limit Orderbook (`Ask`s sorted lowest price first):
            let (ob_units, ob_spent_bits, ob_orders, ob_maker_credits) =
                quote_orderbook_buy(state, asset_id, dx_bits);

            if amm_out >= ob_units && amm_out > 0 && amm_out >= *min_out_units_or_bits {
                let mut pool = state.liquidity_pools[asset_id].clone();
                let k_before = (pool.reserve_xcr.bits() as u128) * (pool.reserve_asset as u128);
                // Cannot overflow: the reserve and the trader's coins are parts of the supply.
                let Some(reserve_after) = pool.reserve_xcr.checked_add(Amount::from_bits(dx_bits))
                else {
                    return reject(state, *tx_id, "pool XCR overflow");
                };
                pool.reserve_xcr = reserve_after;
                pool.reserve_asset -= amm_out;
                let k_after = (pool.reserve_xcr.bits() as u128) * (pool.reserve_asset as u128);
                if k_after < k_before {
                    return reject(state, *tx_id, "pool k-invariant violated");
                }
                let Some(new_xcr) = trader_xcr.checked_sub(tot_xcr_needed) else {
                    return reject(state, *tx_id, "insufficient XCR");
                };
                let fs = charge_split(ctx.supply_floor_bps, *fee);
                records.push(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: Some(pool),
                    lp_updates: Vec::new(),
                    order_updates: Vec::new(),
                    asset_updates: vec![(*trader, *asset_id, trader_units.saturating_add(amm_out))],
                    pocket_updates: vec![(*trader, new_xcr)],
                    fee_burned: fs.burned,
                });
                Change::receipt(
                    records,
                    Some(fs),
                    *tx_id,
                    Amount::from_bits(dx_bits),
                    format!(
                        "best-price swap via pool: {} -> {amm_out} `{ticker}` (order book offered {ob_units})",
                        Amount::from_bits(dx_bits).format_symbolic()
                    ),
                )
            } else if ob_units > 0 && ob_units >= *min_out_units_or_bits {
                let mut p_map: BTreeMap<Address, Amount> = BTreeMap::new();
                let Some(trader_after) = Amount::from_bits(ob_spent_bits)
                    .checked_add(*fee)
                    .and_then(|debit| trader_xcr.checked_sub(debit))
                else {
                    return reject(state, *tx_id, "insufficient XCR");
                };
                p_map.insert(*trader, trader_after);
                for (maker, credit_bits) in ob_maker_credits {
                    // A credit to a missing Pocket would vanish, so the trade does not run.
                    let Some(base) = p_map
                        .get(&maker)
                        .copied()
                        .or_else(|| state.pockets.get(&maker).map(|p| p.state.balance))
                    else {
                        return reject(state, *tx_id, "a maker has no Pocket to be paid into");
                    };
                    p_map.insert(maker, base.saturating_add(Amount::from_bits(credit_bits)));
                }
                let fs = charge_split(ctx.supply_floor_bps, *fee);
                records.push(WalRecord::UpsertLiquidityPool {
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
                });
                Change::receipt(
                    records,
                    Some(fs),
                    *tx_id,
                    Amount::from_bits(ob_spent_bits),
                    format!(
                        "best-price swap via order book: {} -> {ob_units} `{ticker}` (pool offered {amm_out})",
                        Amount::from_bits(ob_spent_bits).format_symbolic()
                    ),
                )
            } else {
                reject(
                    state,
                    *tx_id,
                    "best-price swap: output below min_out on both the pool and the order book",
                )
            }
        } else {
            let dx_units = *amount_in_bits_or_units;
            if trader_units < dx_units || trader_xcr < *fee {
                return reject(state, *tx_id, "insufficient asset units or XCR fee");
            }
            let amm_out_bits = state
                .liquidity_pools
                .get(asset_id)
                .and_then(|p| pool_swap_out(p.reserve_asset, p.reserve_xcr.bits(), dx_units))
                .unwrap_or(0);
            let (ob_sold, ob_out_bits, ob_orders, ob_maker_assets) =
                quote_orderbook_sell(state, asset_id, dx_units);
            let ob_effective = if ob_sold == dx_units { ob_out_bits } else { 0 };

            if amm_out_bits >= ob_effective
                && amm_out_bits > 0
                && amm_out_bits >= *min_out_units_or_bits
            {
                let mut pool = state.liquidity_pools[asset_id].clone();
                let k_before = (pool.reserve_xcr.bits() as u128) * (pool.reserve_asset as u128);
                pool.reserve_asset = pool.reserve_asset.saturating_add(dx_units);
                let Some(reserve_left) = pool
                    .reserve_xcr
                    .checked_sub(Amount::from_bits(amm_out_bits))
                else {
                    return reject(state, *tx_id, "pool XCR reserve too low");
                };
                pool.reserve_xcr = reserve_left;
                let k_after = (pool.reserve_xcr.bits() as u128) * (pool.reserve_asset as u128);
                if k_after < k_before {
                    return reject(state, *tx_id, "pool k-invariant violated");
                }
                // Cannot fail: the trader holds the fee, and the payout is part of the supply.
                let Some(new_xcr) = trader_xcr
                    .checked_add(Amount::from_bits(amm_out_bits))
                    .and_then(|v| v.checked_sub(*fee))
                else {
                    return reject(state, *tx_id, "XCR overflow");
                };
                let fs = charge_split(ctx.supply_floor_bps, *fee);
                records.push(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: Some(pool),
                    lp_updates: Vec::new(),
                    order_updates: Vec::new(),
                    asset_updates: vec![(*trader, *asset_id, trader_units - dx_units)],
                    pocket_updates: vec![(*trader, new_xcr)],
                    fee_burned: fs.burned,
                });
                Change::receipt(
                    records,
                    Some(fs),
                    *tx_id,
                    Amount::from_bits(amm_out_bits),
                    format!(
                        "best-price swap via pool: sold {dx_units} `{ticker}` -> {}",
                        Amount::from_bits(amm_out_bits).format_symbolic()
                    ),
                )
            } else if ob_effective > 0 && ob_effective >= *min_out_units_or_bits {
                let mut a_map: BTreeMap<(Address, Hash32), u64> = BTreeMap::new();
                a_map.insert((*trader, *asset_id), trader_units - dx_units);
                for (maker, gain_u) in ob_maker_assets {
                    let base = a_map
                        .get(&(maker, *asset_id))
                        .copied()
                        .or_else(|| state.asset_balances.get(&(maker, *asset_id)).copied())
                        .unwrap_or(0);
                    a_map.insert((maker, *asset_id), base.saturating_add(gain_u));
                }
                let Some(new_xcr) = trader_xcr
                    .checked_add(Amount::from_bits(ob_effective))
                    .and_then(|v| v.checked_sub(*fee))
                else {
                    return reject(state, *tx_id, "insufficient XCR for fee");
                };
                let fs = charge_split(ctx.supply_floor_bps, *fee);
                records.push(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: None,
                    lp_updates: Vec::new(),
                    order_updates: ob_orders,
                    asset_updates: a_map.into_iter().map(|((o, a), u)| (o, a, u)).collect(),
                    pocket_updates: vec![(*trader, new_xcr)],
                    fee_burned: fs.burned,
                });
                Change::receipt(
                    records,
                    Some(fs),
                    *tx_id,
                    Amount::from_bits(ob_effective),
                    format!(
                        "best-price swap via order book: sold {dx_units} `{ticker}` -> {}",
                        Amount::from_bits(ob_effective).format_symbolic()
                    ),
                )
            } else {
                reject(state, *tx_id, "best-price swap: sell output below min_out")
            }
        }
    }
}

/// What resting asks sell for a budget: units bought, coins spent, the asks as the fill
/// leaves them, and each maker's credit in bits.
type OrderbookBuyQuote = (u64, u64, Vec<StoredOrder>, Vec<(Address, u64)>);
/// What resting bids pay for units: units sold, coins paid, the bids as the fill leaves them,
/// and each maker's units.
type OrderbookSellQuote = (u64, u64, Vec<StoredOrder>, Vec<(Address, u64)>);

fn quote_orderbook_buy(
    state: &LedgerState,
    asset_id: &Hash32,
    mut rem_budget_bits: u64,
) -> OrderbookBuyQuote {
    let mut ask_keys: Vec<(u64, u64, Hash32)> = state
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
        let base_ask = &state.book_orders[&oid];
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
    state: &LedgerState,
    asset_id: &Hash32,
    mut rem_units: u64,
) -> OrderbookSellQuote {
    let mut bid_keys: Vec<(u64, u64, Hash32)> = state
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
        let base_bid = &state.book_orders[&oid];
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
