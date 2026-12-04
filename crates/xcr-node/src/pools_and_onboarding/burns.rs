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

//! Burning coins or tokens with a receipt.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_burn_with_receipt(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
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
        let fee_bound_digest = xcr_contracts::held_payments_and_drops::burn_receipt_signing_digest(
            chain, burn_id, *fee,
        );
        let burn_sig_ok = verify_gift_or_burn_sig(burner_pubkey, burner, &fee_bound_digest, sig65)
            || (*fee == min_fee && verify_gift_or_burn_sig(burner_pubkey, burner, burn_id, sig65));
        if expected != *burn_id
            || !burn_sig_ok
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
        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);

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
            crate::add_unsettled_fee(unsettled_fee_bits, &fs);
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
            ledger.flush_wal()?;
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
            crate::add_unsettled_fee(unsettled_fee_bits, &fs);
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
            ledger.flush_wal()?;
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
