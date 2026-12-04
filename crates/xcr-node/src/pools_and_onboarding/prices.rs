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

//! Price feeds: the pools-and-prices query, price reports and payments priced in a local currency.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_get_pools_and_prices(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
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

pub(super) fn handle_submit_price_report(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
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
        let expected =
            price_report_digest(chain, reporter, feed_id, *price_micros, *timestamp_unix);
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
        if !ledger.price_feeds.contains_key(feed_id) && ledger.price_feeds.len() >= 64 {
            return Ok((
                reject(ledger, *tx_id, "maximum active price feeds reached"),
                false,
            ));
        }
        if ledger
            .price_feeds
            .get(feed_id)
            .is_some_and(|m| !m.contains_key(reporter) && m.len() >= 256)
        {
            return Ok((
                reject(ledger, *tx_id, "maximum reporters for feed reached"),
                false,
            ));
        }
        if let Some(prev_ts) = ledger
            .price_feeds
            .get(feed_id)
            .and_then(|m| m.get(reporter))
            .map(|&(_, ts)| ts)
            && *timestamp_unix < prev_ts.saturating_add(60)
        {
            return Ok((
                reject(
                    ledger,
                    *tx_id,
                    "stale or rate-limited price report (min 60s between updates)",
                ),
                false,
            ));
        }
        ledger.append_nosync(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: *tx_id,
            oracle_report: Some((feed_id.clone(), *reporter, *price_micros, *timestamp_unix)),
            free_slot: None,
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })?;
        ledger.flush_wal()?;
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

pub(super) fn handle_local_currency_payment(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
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
        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        ledger.append_nosync(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: *tx_id,
            oracle_report: None,
            free_slot: None,
            pocket_updates,
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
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
