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

//! **Reference prices** and **local-currency payments**.
//!
//! A funded Pocket reports a price for a feed ([`NodeRpcRequest::SubmitPriceReport`]), at most
//! once a minute; the feed's reference price is the trimmed median of its reporters' latest
//! reports. [`NodeRpcRequest::LocalCurrencyPayment`] pays an amount in a local currency at that
//! reference price, up to the payer's limit. [`NodeRpcRequest::GetPoolsAndPrices`] lists the
//! liquidity pools and the feeds' reference prices.

use xcr_contracts::free_transfers::FREE_TRANSFER_MIN_BALANCE_BITS;
use xcr_contracts::price_feeds::{
    compute_trimmed_median_micros, fiat_cents_to_xcr, is_valid_feed_id, local_currency_pay_digest,
    price_report_digest, verify_price_sig_in,
};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// Answers a [`NodeRpcRequest::GetPoolsAndPrices`]: up to 24 pools with liquidity and up to
/// 24 feeds with their reference price.
pub fn pools_and_prices(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetPoolsAndPrices = req else {
        unreachable!("dispatched by request type")
    };
    {
        let pools = state
            .liquidity_pools
            .values()
            .filter(|p| p.total_lp_shares > 0)
            .take(24)
            .map(|p| {
                let ticker = state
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
        let feeds = state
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
        Outcome::Answer(NodeRpcResponse::PoolsAndPricesSnapshot { pools, feeds })
    }
}

/// Runs a [`NodeRpcRequest::SubmitPriceReport`].
pub fn submit_report(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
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
        if state.spent_nullifiers.contains(tx_id) {
            return unchanged(state, *tx_id, Amount::ZERO, "price report recorded");
        }
        let expected =
            price_report_digest(chain, reporter, feed_id, *price_micros, *timestamp_unix);
        if !is_valid_feed_id(feed_id)
            || *price_micros == 0
            || expected != *tx_id
            || !verify_price_sig_in(state, reporter_pubkey, reporter, tx_id, sig65)
        {
            return reject(state, *tx_id, "invalid price report signature");
        }
        let rep_bal = state
            .pockets
            .get(reporter)
            .map(|p| p.state.balance.bits())
            .unwrap_or(0);
        if rep_bal < FREE_TRANSFER_MIN_BALANCE_BITS {
            return reject(
                state,
                *tx_id,
                "a price reporter's Pocket must hold >= 1.000000 XCR",
            );
        }
        if !state.price_feeds.contains_key(feed_id) && state.price_feeds.len() >= 64 {
            return reject(state, *tx_id, "maximum active price feeds reached");
        }
        if state
            .price_feeds
            .get(feed_id)
            .is_some_and(|m| !m.contains_key(reporter) && m.len() >= 256)
        {
            return reject(state, *tx_id, "maximum reporters for feed reached");
        }
        if let Some(prev_ts) = state
            .price_feeds
            .get(feed_id)
            .and_then(|m| m.get(reporter))
            .map(|&(_, ts)| ts)
            && *timestamp_unix < prev_ts.saturating_add(60)
        {
            return reject(
                state,
                *tx_id,
                "stale or rate-limited price report (min 60s between updates)",
            );
        }
        records.push(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: *tx_id,
            oracle_report: Some((feed_id.clone(), *reporter, *price_micros, *timestamp_unix)),
            free_slot: None,
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        });
        // The feed as the record leaves it: this reporter's latest report replaces its last.
        let mut reports = state.price_feeds.get(feed_id).cloned().unwrap_or_default();
        reports.insert(*reporter, (*price_micros, *timestamp_unix));
        let prices: Vec<u64> = reports.values().map(|&(p, _)| p).collect();
        let med = compute_trimmed_median_micros(&prices).unwrap_or(*price_micros);
        Change::receipt(
            records,
            None,
            *tx_id,
            Amount::ZERO,
            format!(
                "price `{feed_id}` updated -> trimmed median = {}.{:06} ({} reporters)",
                med / 1_000_000,
                med % 1_000_000,
                prices.len()
            ),
        )
    }
}

/// Runs a [`NodeRpcRequest::LocalCurrencyPayment`] at the feed's reference price.
pub fn local_currency_payment(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let min_fee = ctx.min_fee;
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
        if state.spent_nullifiers.contains(tx_id) {
            return unchanged(state, *tx_id, *max_xcr_spend, "fiat payment settled");
        }
        let expected = local_currency_pay_digest(
            chain,
            payer,
            recipient,
            feed_id,
            *fiat_cents,
            *max_xcr_spend,
            *fee,
            salt,
        );
        if expected != *tx_id
            || !verify_price_sig_in(state, payer_pubkey, payer, tx_id, sig65)
            || *fee < min_fee
        {
            return reject(state, *tx_id, "invalid LocalCurrencyPayment signature");
        }
        let Some(reps) = state.price_feeds.get(feed_id) else {
            return reject(state, *tx_id, "price feed not found");
        };
        let prices: Vec<u64> = reps.values().map(|&(p, _)| p).collect();
        let Some(med_micros) = compute_trimmed_median_micros(&prices) else {
            return reject(state, *tx_id, "no current price reports");
        };
        let Some(xcr_due) = fiat_cents_to_xcr(*fiat_cents, med_micros) else {
            return reject(state, *tx_id, "fiat-to-XCR conversion failed");
        };
        if xcr_due > *max_xcr_spend {
            return reject(
                state,
                *tx_id,
                "XCR at the reference price exceeds max_xcr_spend",
            );
        }
        if let Err(reason) = state.check_deposit_filter_allowed(payer, recipient, xcr_due) {
            return reject(state, *tx_id, reason);
        }
        let Some(tot) = xcr_due.checked_add(*fee) else {
            return reject(state, *tx_id, "overflow");
        };
        let Some(p_cur) = state.pockets.get(payer).map(|p| p.state.balance) else {
            return reject(state, *tx_id, "payer Pocket not found");
        };
        let Some(p_new) = p_cur.checked_sub(tot) else {
            return reject(state, *tx_id, "insufficient payer balance");
        };
        let pocket_updates = if payer == recipient {
            vec![(*payer, p_cur.checked_sub(*fee).unwrap_or(p_new))]
        } else {
            let Some(r_cur) = state.pockets.get(recipient).map(|p| p.state.balance) else {
                return reject(state, *tx_id, "recipient Pocket not found");
            };
            let Some(r_new) = r_cur.checked_add(xcr_due) else {
                return reject(state, *tx_id, "recipient overflow");
            };
            vec![(*payer, p_new), (*recipient, r_new)]
        };
        let fs = charge_split(ctx.supply_floor_bps, *fee);
        records.push(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: *tx_id,
            oracle_report: None,
            free_slot: None,
            pocket_updates,
            fee_burned: fs.burned,
        });
        Change::receipt(
            records,
            Some(fs),
            *tx_id,
            xcr_due,
            format!(
                "settled {}.{:02} via `{feed_id}` ({}.{:06}) -> {}",
                fiat_cents / 100,
                fiat_cents % 100,
                med_micros / 1_000_000,
                med_micros % 1_000_000,
                xcr_due.format_symbolic()
            ),
        )
    }
}
