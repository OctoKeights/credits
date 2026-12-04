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

//! Held payments: create, claim and take back.

use super::*;
use xcr_types::ChainDomain;

/// Returns every held payment that has expired unclaimed by `time_unix` to its sender, and
/// returns how many it refunded. `time_unix` is a seal's time, so every node refunds the same
/// payments at the same point in the order, after the operations the seal lists: a claim in the
/// same seal still wins.
///
/// The refund is recorded under the id the sender's own take-back would have had
/// ([`held_payment_claim_digest`] of the payment and its sender), so a take-back sent later is
/// answered as already done instead of paying twice. A payment whose sender has no Pocket to be
/// refunded into, or whose refund would overflow it, stays held. Payments that never expire
/// (`expiry_unix == u64::MAX`, an inheritance share waiting for its heir) are never due.
pub fn refund_expired_held_payments(
    chain: &ChainDomain,
    ledger: &mut PersistentLedger,
    time_unix: u64,
) -> io::Result<usize> {
    let due: Vec<Hash32> = ledger
        .held_payments
        .values()
        .filter(|h| !h.closed && h.expiry_unix != u64::MAX && h.expiry_unix <= time_unix)
        .map(|h| h.claim_id)
        .collect();
    let mut refunded = 0;
    for claim_id in due {
        let Some(mut held) = ledger.held_payments.get(&claim_id).cloned() else {
            continue;
        };
        let refund_id = held_payment_claim_digest(chain, &claim_id, &held.sender);
        if held.closed || ledger.spent_nullifiers.contains(&refund_id) {
            continue;
        }
        let Some(balance) = ledger.pockets.get(&held.sender).map(|p| p.state.balance) else {
            continue;
        };
        let Some(credited) = balance.checked_add(held.amount) else {
            continue;
        };
        let sender = held.sender;
        held.closed = true;
        ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: refund_id,
            held_payment: Some(held),
            drop_entry: None,
            auto_onboard_pocket: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            pocket_updates: vec![(sender, credited)],
            total_burned_delta: Amount::ZERO,
        })?;
        refunded += 1;
    }
    if refunded > 0 {
        ledger.flush_wal()?;
    }
    Ok(refunded)
}

pub(super) fn handle_create_held_payment(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::CreateHeldPayment {
        claim_id,
        sender,
        sender_pubkey,
        recipient,
        amount,
        expiry_unix,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(claim_id) {
            return Ok((
                already_ok(ledger, *claim_id, *amount, "held payment recorded"),
                false,
            ));
        }
        let expected =
            held_payment_create_digest(chain, sender, recipient, *amount, *expiry_unix, *fee, salt);
        if expected != *claim_id
            || !verify_gift_or_burn_sig(sender_pubkey, sender, claim_id, sig65)
            || amount.is_zero()
            || *fee < min_fee
        {
            return Ok((
                reject(ledger, *claim_id, "invalid CreateHeldPayment signature"),
                false,
            ));
        }
        let Some(tot) = amount.checked_add(*fee) else {
            return Ok((reject(ledger, *claim_id, "overflow"), false));
        };
        let Some(s_cur) = ledger.pockets.get(sender).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *claim_id, "sender Pocket not found"), false));
        };
        let Some(s_new) = s_cur.checked_sub(tot) else {
            return Ok((
                reject(ledger, *claim_id, "insufficient sender balance"),
                false,
            ));
        };
        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: *claim_id,
            held_payment: Some(StoredHeldPayment {
                claim_id: *claim_id,
                sender: *sender,
                recipient: *recipient,
                amount: *amount,
                expiry_unix: *expiry_unix,
                closed: false,
            }),
            drop_entry: None,
            auto_onboard_pocket: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            pocket_updates: vec![(*sender, s_new)],
            total_burned_delta: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *claim_id,
                amount: *amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "locked {} HeldPayment for {} (unregistered onboarding ready)",
                    amount.format_symbolic(),
                    recipient.short_hex()
                ),
            },
            true,
        ))
    }
}

pub(super) fn handle_claim_or_reclaim_held_payment(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::ClaimOrReclaimHeldPayment {
        claim_id,
        actor,
        actor_pubkey,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        let sweep_tx = held_payment_claim_digest(chain, claim_id, actor);
        if ledger.spent_nullifiers.contains(&sweep_tx) {
            return Ok((
                already_ok(ledger, sweep_tx, Amount::ZERO, "held payment claimed"),
                false,
            ));
        }
        if !verify_gift_or_burn_sig(actor_pubkey, actor, &sweep_tx, sig65) {
            return Ok((reject(ledger, sweep_tx, "invalid sweep signature"), false));
        }
        let Some(mut cl) = ledger.held_payments.get(claim_id).cloned() else {
            return Ok((reject(ledger, *claim_id, "HeldPayment not found"), false));
        };
        if cl.closed {
            return Ok((
                reject(ledger, *claim_id, "HeldPayment already closed"),
                false,
            ));
        }
        let amt = cl.amount;
        let (onboard, pocket_updates, label) = if *actor == cl.recipient {
            if let Some(sp) = ledger.pockets.get(actor) {
                let Some(nb) = sp.state.balance.checked_add(amt) else {
                    return Ok((reject(ledger, *claim_id, "overflow"), false));
                };
                (None, vec![(*actor, nb)], "swept into existing Pocket")
            } else {
                let st = PocketState::new(amt, xcr_types::DEFAULT_POCKET_DAILY_LIMIT);
                (
                    Some((*actor, *actor_pubkey, st)),
                    Vec::new(),
                    "auto-created & funded brand-new Pocket in 1-RTT",
                )
            }
        } else if *actor == cl.sender && now_unix >= cl.expiry_unix {
            // The payment stays held until its sender has a Pocket to take it back into.
            let Some(s_cur) = ledger.pockets.get(actor).map(|p| p.state.balance) else {
                return Ok((
                    reject(
                        ledger,
                        *claim_id,
                        "the sender has no Pocket to be refunded into",
                    ),
                    false,
                ));
            };
            (
                None,
                vec![(*actor, s_cur.saturating_add(amt))],
                "expired unclaimed balance refunded to sender",
            )
        } else {
            return Ok((
                reject(
                    ledger,
                    *claim_id,
                    "unauthorized sweep or expiry not yet reached",
                ),
                false,
            ));
        };
        cl.closed = true;
        ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: sweep_tx,
            held_payment: Some(cl),
            drop_entry: None,
            auto_onboard_pocket: onboard,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            pocket_updates,
            total_burned_delta: Amount::ZERO,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *claim_id,
                amount: amt,
                new_state_root: ledger.state_merkle_root(),
                message: format!("{} ({label})", amt.format_symbolic()),
            },
            true,
        ))
    }
}
