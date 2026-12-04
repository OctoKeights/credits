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

//! **Burn receipts**: [`NodeRpcRequest::BurnWithReceipt`] destroys coins or token units from
//! the burner's Pocket and records the burn's id, so the same burn is recorded once.

use xcr_contracts::held_payments_and_drops::{burn_receipt_digest, verify_gift_or_burn_sig_in};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain};
use xcr_wire::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// Runs a [`NodeRpcRequest::BurnWithReceipt`] of coins, or of a token's units when `asset_id` is set.
pub fn burn_with_receipt(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let min_fee = ctx.min_fee;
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
        if state.spent_nullifiers.contains(burn_id) {
            return unchanged(state, *burn_id, Amount::ZERO, "burn recorded");
        }
        let expected =
            burn_receipt_digest(burner, asset_id.as_ref(), *amount_bits_or_units, memo, salt);
        // The signature covers the network and this genesis, not the id alone. An id does
        // not name the chain, so a signature over it would burn the same amount on any
        // other network, or on a later run of this one, whenever the fee is the minimum.
        let fee_bound_digest = xcr_contracts::held_payments_and_drops::burn_receipt_signing_digest(
            chain, burn_id, *fee,
        );
        let burn_sig_ok =
            verify_gift_or_burn_sig_in(state, burner_pubkey, burner, &fee_bound_digest, sig65);
        if expected != *burn_id
            || !burn_sig_ok
            || *amount_bits_or_units == 0
            || memo.len() > 48
            || *fee < min_fee
        {
            return reject(state, *burn_id, "invalid BurnReceipt signature");
        }
        let Some(b_cur) = state.pockets.get(burner).map(|p| p.state.balance) else {
            return reject(state, *burn_id, "burner Pocket not found");
        };
        let fs = charge_split(ctx.supply_floor_bps, *fee);

        if let Some(aid) = asset_id {
            let Some(na) = state.tokens.get(aid) else {
                return reject(state, *burn_id, "token not found");
            };
            let cur_u = state
                .asset_balances
                .get(&(*burner, *aid))
                .copied()
                .unwrap_or(0);
            if cur_u < *amount_bits_or_units || na.total_supply < *amount_bits_or_units {
                return reject(state, *burn_id, "insufficient asset units");
            }
            let Some(b_new) = b_cur.checked_sub(*fee) else {
                return reject(state, *burn_id, "insufficient XCR for fee");
            };
            let ticker = na.ticker.clone();
            let new_sup = na.total_supply - *amount_bits_or_units;
            records.push(WalRecord::UpsertHeldGiftOrBurn {
                tx_id: *burn_id,
                held_payment: None,
                drop_entry: None,
                auto_onboard_pocket: None,
                asset_supply_update: Some((*aid, new_sup)),
                asset_updates: vec![(*burner, *aid, cur_u - *amount_bits_or_units)],
                pocket_updates: vec![(*burner, b_new)],
                total_burned_delta: fs.burned,
            });
            Change::receipt(
                records,
                Some(fs),
                *burn_id,
                Amount::ZERO,
                format!(
                    "burn receipt: destroyed {} `{ticker}` (new supply={new_sup}, memo=\"{memo}\")",
                    amount_bits_or_units
                ),
            )
        } else {
            let burn_amt = Amount::from_bits(*amount_bits_or_units);
            let Some(tot) = burn_amt.checked_add(*fee) else {
                return reject(state, *burn_id, "overflow");
            };
            let Some(b_new) = b_cur.checked_sub(tot) else {
                return reject(state, *burn_id, "insufficient XCR to burn");
            };
            let Some(burned_delta) = burn_amt.checked_add(fs.burned) else {
                return reject(state, *burn_id, "burn delta overflow");
            };
            records.push(WalRecord::UpsertHeldGiftOrBurn {
                tx_id: *burn_id,
                held_payment: None,
                drop_entry: None,
                auto_onboard_pocket: None,
                asset_supply_update: None,
                asset_updates: Vec::new(),
                pocket_updates: vec![(*burner, b_new)],
                total_burned_delta: burned_delta,
            });
            Change::receipt(
                records,
                Some(fs),
                *burn_id,
                burn_amt,
                format!(
                    "burn receipt: permanently burned {} (memo=\"{memo}\")",
                    burn_amt.format_symbolic()
                ),
            )
        }
    }
}
