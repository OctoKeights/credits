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

//! **Metered cheques**, on the node (`xcr_sdk::metered_checks` has the rules).
//!
//! A metered cheque lets its payee take money from the drawer's Pocket once, before the
//! cheque expires, up to the latest running total the cheque's meter key signed and never
//! above the cheque's ceiling. [`NodeRpcRequest::CashOrCancelMeteredCheck`] cashes one (the
//! payee signs) or cancels one (the drawer signs).
//!
//! It is the plain cheque's handler with one more condition, and it keeps the plain cheque's
//! bookkeeping: the drawer pays the amount and the network's fee on top, a cancel costs the
//! drawer the network's minimum fee, and both are recorded with the same record (`WalRecord::SettleCheck`), which puts
//! the cheque's id among the spent ids so that it is cashed or cancelled once.
//!
//! The request is a contract operation: it runs at the time of the seal that lists it
//! (`docs/CONSENSUS_PONC.md` §4.2.1), and that time is the only clock used here.
//!
//! **Where it differs from the plain cheque's handler.**
//!
//! - *The payee must already have a Pocket.* A cash writes one record, which takes the money
//!   from the drawer and pays the payee. A payee with no Pocket is refused, as for a payment
//!   channel or a pledge, and no Pocket is opened on the side.
//! - *On a network whose accounts must be quantum-safe, so must the meter key be.* Otherwise
//!   the meter would be the one signature on the way to the money that a classical key could
//!   make.
//!
//! **What the node cannot promise.** Nothing is locked for a cheque. If the drawer's Pocket
//! does not hold the amount and the fee when the cash runs, the cash is refused and the cheque
//! stays uncashed (it may be tried again before it expires). If the drawer cancelled first,
//! the cheque is dead.

use super::*;
use xcr_types::ChainDomain;

use xcr_contracts::metered_checks::{
    MeterReading, MeteredCash, MeteredCheck, check_metered_cancel, check_metered_cash,
};

pub(super) fn handle_cash_or_cancel_metered_check(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        now_unix,
        min_fee,
        hybrid_accounts_only,
        ..
    } = *ctx;
    let NodeRpcRequest::CashOrCancelMeteredCheck {
        is_cancel,
        check_bytes,
        check_id,
        actor_pubkey,
        actual_amount,
        reading_amount,
        reading_sig,
        actor_sig,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let id = *check_id;
    if ledger.spent_nullifiers.contains(&id) {
        return Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                contract_id: id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: "this metered cheque was already cashed or cancelled".to_owned(),
            },
            false,
        ));
    }
    // The bytes are only laid out here. The rule below checks the id and the drawer's
    // signature, for a cash and for a cancel alike.
    let Some(chk) = MeteredCheck::decode_unverified(check_bytes) else {
        return Ok((reject(ledger, id, "this is not a metered cheque"), false));
    };
    if chk.check_id != id {
        return Ok((
            reject(ledger, id, "the request names another cheque's id"),
            false,
        ));
    }

    if *is_cancel {
        if let Err(e) = check_metered_cancel(chain, &chk, actor_pubkey, actor_sig) {
            return Ok((reject(ledger, id, &e.to_string()), false));
        }
        // A cancel writes state like any other operation, so the drawer pays the network's
        // minimum fee, taken by the one record it writes.
        let Some(drawer_after) = ledger
            .pockets
            .get(&chk.drawer)
            .and_then(|p| p.state.balance.checked_sub(min_fee))
        else {
            return Ok((
                reject(
                    ledger,
                    id,
                    "the drawer's Pocket cannot pay the fee to cancel",
                ),
                false,
            ));
        };
        let split = crate::charge_split(ctx.supply_floor_bps, min_fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &split);
        ledger.append_nosync(WalRecord::SettleCheck {
            check_id: id,
            pocket_updates: vec![(chk.drawer, drawer_after)],
            fee_burned: split.burned,
            auto_onboard_pocket: None,
        })?;
        // The marker that tells a cancelled cheque from a cashed one on chain.
        ledger.append_nosync(WalRecord::RecordSpentNullifiers {
            nullifiers: vec![check_cancelled_marker(&id)],
        })?;
        ledger.flush_wal()?;
        return Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "metered cheque cancelled for the fee of {}: it can no longer be cashed",
                    min_fee.format_symbolic()
                ),
            },
            true,
        ));
    }

    if hybrid_accounts_only && !chk.meter_pubkey.scheme.is_quantum_safe_account() {
        return Ok((
            reject(
                ledger,
                id,
                "on this network a cheque's meter key must be a quantum-safe hybrid key",
            ),
            false,
        ));
    }
    let reading = MeterReading {
        check_id: id,
        cumulative_amount: *reading_amount,
        meter_sig: reading_sig.clone(),
    };
    let amount = match check_metered_cash(
        chain,
        &MeteredCash {
            check: &chk,
            reading: &reading,
            amount: *actual_amount,
            payee_pubkey: actor_pubkey,
            payee_sig: actor_sig,
        },
        now_unix,
    ) {
        Ok(amount) => amount,
        Err(e) => return Ok((reject(ledger, id, &e.to_string()), false)),
    };

    // The drawer pays the amount and the fee on top, as for a plain cheque.
    let Some(total_debit) = amount.checked_add(min_fee) else {
        return Ok((reject(ledger, id, "the amount is too large"), false));
    };
    let Some(drawer_balance) = ledger.pockets.get(&chk.drawer).map(|p| p.state.balance) else {
        return Ok((
            reject(ledger, id, "the Pocket this cheque draws on does not exist"),
            false,
        ));
    };
    let mut updates = Vec::with_capacity(2);
    if chk.drawer == chk.payee {
        // A cheque to oneself moves nothing: only the fee is taken.
        let Some(after_fee) = drawer_balance.checked_sub(min_fee) else {
            return Ok((
                reject(ledger, id, "the drawer's Pocket does not hold the fee"),
                false,
            ));
        };
        updates.push((chk.drawer, after_fee));
    } else {
        let Some(drawer_after) = drawer_balance.checked_sub(total_debit) else {
            return Ok((
                reject(
                    ledger,
                    id,
                    "the cheque bounced: the drawer's Pocket does not hold the amount and the fee",
                ),
                false,
            ));
        };
        // Money leaving the drawer must have a Pocket to land in: a credit to a missing Pocket
        // would vanish.
        let Some(payee_balance) = ledger.pockets.get(&chk.payee).map(|p| p.state.balance) else {
            return Ok((
                reject(
                    ledger,
                    id,
                    "the payee has no Pocket to be paid into (open one, then cash again)",
                ),
                false,
            ));
        };
        let Some(payee_after) = payee_balance.checked_add(amount) else {
            return Ok((
                reject(ledger, id, "the payee's Pocket cannot hold that much"),
                false,
            ));
        };
        // The drawer's debit comes first in the one record this cash writes: the seal that
        // runs it must have reserved the drawer's Pocket.
        updates.push((chk.drawer, drawer_after));
        updates.push((chk.payee, payee_after));
    }
    let split = crate::charge_split(ctx.supply_floor_bps, min_fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &split);
    ledger.append_nosync(WalRecord::SettleCheck {
        check_id: id,
        pocket_updates: updates,
        fee_burned: split.burned,
        auto_onboard_pocket: None,
    })?;
    ledger.flush_wal()?;
    Ok((
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id: id,
            amount,
            new_state_root: ledger.state_merkle_root(),
            message: format!(
                "metered cheque cashed for {} (meter reading {}, ceiling {})",
                amount.format_symbolic(),
                reading_amount.format_symbolic(),
                chk.max_amount.format_symbolic()
            ),
        },
        true,
    ))
}
