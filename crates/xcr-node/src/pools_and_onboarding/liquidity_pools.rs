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

//! Liquidity pools: adding and removing liquidity.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_pool_liquidity(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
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
            chain,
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

            let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
            crate::add_unsettled_fee(unsettled_fee_bits, &fs);
            ledger.append_nosync(WalRecord::UpsertLiquidityPool {
                tx_id: *tx_id,
                pool: Some(pool),
                lp_updates: vec![(*provider, *asset_id, cur_lp + minted_lp)],
                order_updates: Vec::new(),
                asset_updates: vec![(*provider, *asset_id, cur_units - add_units)],
                pocket_updates: vec![(*provider, new_xcr)],
                fee_burned: fs.burned,
            })?;
            ledger.flush_wal()?;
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

            let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
            crate::add_unsettled_fee(unsettled_fee_bits, &fs);
            ledger.append_nosync(WalRecord::UpsertLiquidityPool {
                tx_id: *tx_id,
                pool: Some(pool),
                lp_updates: vec![(*provider, *asset_id, cur_lp - burn_lp)],
                order_updates: Vec::new(),
                asset_updates: vec![(*provider, *asset_id, cur_units.saturating_add(out_units))],
                pocket_updates: vec![(*provider, new_xcr)],
                fee_burned: fs.burned,
            })?;
            ledger.flush_wal()?;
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
