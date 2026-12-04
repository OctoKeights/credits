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

//! **Held payments**: money sent to someone who may not have a Pocket yet.
//!
//! [`NodeRpcRequest::CreateHeldPayment`] takes the amount and the fee from the sender and holds
//! the amount for the recipient until an expiry. [`NodeRpcRequest::ClaimOrReclaimHeldPayment`]
//! pays it to the recipient (opening their Pocket with the protocol's default daily limit if
//! need be), or, after the expiry, back to the sender. At each seal, [`refund_expired`] returns
//! every expired unclaimed payment to its sender.

use std::collections::BTreeMap;

use xcr_contracts::held_payments_and_drops::{
    held_payment_claim_digest, held_payment_create_digest, verify_gift_or_burn_sig_in,
};
use xcr_state::{LedgerState, StoredHeldPayment, WalRecord};
use xcr_types::{Address, Amount, ChainDomain, PocketState};
use xcr_wire::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// The records that return every held payment that has expired unclaimed by `time_unix` to
/// its sender. `time_unix` is a seal's time, so every node refunds the same payments at the
/// same point in the order, after the operations the seal lists: a claim in the same seal
/// still wins.
///
/// The refund is recorded under the id the sender's own take-back would have had
/// ([`held_payment_claim_digest`] of the payment and its sender), so a take-back sent later is
/// answered as already done instead of paying twice. A payment whose sender has no Pocket to be
/// refunded into, or whose refund would overflow it, stays held. Payments that never expire
/// (`expiry_unix == u64::MAX`, an inheritance share waiting for its heir) are never due.
/// Refunds are in claim id order, and each reads the sender's balance as the refunds before it
/// left it.
pub fn refund_expired(chain: &ChainDomain, state: &LedgerState, time_unix: u64) -> Vec<WalRecord> {
    let mut records = Vec::new();
    let mut written: BTreeMap<Address, Amount> = BTreeMap::new();
    let due = state
        .held_payments
        .values()
        .filter(|h| !h.closed && h.expiry_unix != u64::MAX && h.expiry_unix <= time_unix);
    for held in due {
        let mut held = held.clone();
        let refund_id = held_payment_claim_digest(chain, &held.claim_id, &held.sender);
        if state.spent_nullifiers.contains(&refund_id) {
            continue;
        }
        let Some(balance) = written
            .get(&held.sender)
            .copied()
            .or_else(|| state.pockets.get(&held.sender).map(|p| p.state.balance))
        else {
            continue;
        };
        let Some(credited) = balance.checked_add(held.amount) else {
            continue;
        };
        let sender = held.sender;
        held.closed = true;
        written.insert(sender, credited);
        records.push(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: refund_id,
            held_payment: Some(held),
            drop_entry: None,
            auto_onboard_pocket: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            pocket_updates: vec![(sender, credited)],
            total_burned_delta: Amount::ZERO,
        });
    }
    records
}

/// Runs a [`NodeRpcRequest::CreateHeldPayment`].
pub fn create(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let min_fee = ctx.min_fee;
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
        if state.spent_nullifiers.contains(claim_id) {
            return unchanged(state, *claim_id, *amount, "held payment recorded");
        }
        let expected =
            held_payment_create_digest(chain, sender, recipient, *amount, *expiry_unix, *fee, salt);
        if expected != *claim_id
            || !verify_gift_or_burn_sig_in(state, sender_pubkey, sender, claim_id, sig65)
            || amount.is_zero()
            || *fee < min_fee
        {
            return reject(state, *claim_id, "invalid CreateHeldPayment signature");
        }
        let Some(tot) = amount.checked_add(*fee) else {
            return reject(state, *claim_id, "overflow");
        };
        let Some(s_cur) = state.pockets.get(sender).map(|p| p.state.balance) else {
            return reject(state, *claim_id, "sender Pocket not found");
        };
        let Some(s_new) = s_cur.checked_sub(tot) else {
            return reject(state, *claim_id, "insufficient sender balance");
        };
        let fs = charge_split(ctx.supply_floor_bps, *fee);
        records.push(WalRecord::UpsertHeldGiftOrBurn {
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
        });
        Change::receipt(
            records,
            Some(fs),
            *claim_id,
            *amount,
            format!(
                "locked {} HeldPayment for {} (unregistered onboarding ready)",
                amount.format_symbolic(),
                recipient.short_hex()
            ),
        )
    }
}

/// Runs a [`NodeRpcRequest::ClaimOrReclaimHeldPayment`] at the seal's time.
pub fn claim_or_reclaim(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let now_unix = ctx.now_unix;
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
        if state.spent_nullifiers.contains(&sweep_tx) {
            return unchanged(state, sweep_tx, Amount::ZERO, "held payment claimed");
        }
        if !verify_gift_or_burn_sig_in(state, actor_pubkey, actor, &sweep_tx, sig65) {
            return reject(state, sweep_tx, "invalid sweep signature");
        }
        let Some(mut cl) = state.held_payments.get(claim_id).cloned() else {
            return reject(state, *claim_id, "HeldPayment not found");
        };
        if cl.closed {
            return reject(state, *claim_id, "HeldPayment already closed");
        }
        let amt = cl.amount;
        let (onboard, pocket_updates, label) = if *actor == cl.recipient {
            if let Some(sp) = state.pockets.get(actor) {
                let Some(nb) = sp.state.balance.checked_add(amt) else {
                    return reject(state, *claim_id, "overflow");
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
            let Some(s_cur) = state.pockets.get(actor).map(|p| p.state.balance) else {
                return reject(
                    state,
                    *claim_id,
                    "the sender has no Pocket to be refunded into",
                );
            };
            (
                None,
                vec![(*actor, s_cur.saturating_add(amt))],
                "expired unclaimed balance refunded to sender",
            )
        } else {
            return reject(
                state,
                *claim_id,
                "unauthorized sweep or expiry not yet reached",
            );
        };
        cl.closed = true;
        records.push(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: sweep_tx,
            held_payment: Some(cl),
            drop_entry: None,
            auto_onboard_pocket: onboard,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            pocket_updates,
            total_burned_delta: Amount::ZERO,
        });
        Change::receipt(
            records,
            None,
            *claim_id,
            amt,
            format!("{} ({label})", amt.format_symbolic()),
        )
    }
}
