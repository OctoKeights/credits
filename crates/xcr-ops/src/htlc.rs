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

//! Hash time-locked contracts: lock, claim with the preimage, refund after expiry.

use xcr_contracts::htlc_offers::{htlc_lock_signing_digest, verify_htlc_preimage};
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::Signature;
use xcr_state::{LedgerState, StoredHtlc, WalRecord};
use xcr_types::{Amount, ChainDomain};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// `LockHtlc`: locks `amount` from the sender's Pocket until the preimage of `hashlock` is
/// revealed or `expiry_unix` passes.
pub fn lock(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::LockHtlc {
        escrow_id,
        sender,
        sender_pubkey,
        recipient,
        amount,
        fee,
        hashlock,
        expiry_unix,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.htlcs.contains_key(escrow_id) {
        return unchanged(
            state,
            *escrow_id,
            *amount,
            "HTLC already locked (idempotent)",
        );
    }
    let expected_id = htlc_lock_signing_digest(
        chain,
        sender,
        recipient,
        *amount,
        *fee,
        hashlock,
        *expiry_unix,
        salt,
    );
    let sig_ok = Signature::from_bytes(sig65)
        .is_some_and(|s| sender_pubkey.verify(expected_id.as_bytes(), &s));
    if !may_act(state, sender, sender_pubkey) || expected_id != *escrow_id || !sig_ok {
        return reject(state, *escrow_id, "invalid HTLC lock signature or digest");
    }
    if amount.is_zero() || *fee < ctx.min_fee || *expiry_unix <= ctx.now_unix {
        return reject(
            state,
            *escrow_id,
            "invalid HTLC amount, fee, or past expiry",
        );
    }
    if !state.pockets.contains_key(recipient) {
        return reject(
            state,
            *escrow_id,
            "recipient Pocket must be registered first",
        );
    }
    let Some(total_debit) = amount.checked_add(*fee) else {
        return reject(state, *escrow_id, "HTLC amount overflow");
    };
    let Some(sender_sp) = state.pockets.get(sender) else {
        return reject(state, *escrow_id, "sender Pocket not found");
    };
    let Some(new_sender_bal) = sender_sp.state.balance.checked_sub(total_debit) else {
        return reject(state, *escrow_id, "insufficient Pocket balance for HTLC");
    };
    let fs = charge_split(ctx.supply_floor_bps, *fee);
    let htlc = StoredHtlc {
        escrow_id: *escrow_id,
        sender: *sender,
        recipient: *recipient,
        amount: *amount,
        hashlock: *hashlock,
        expiry_unix: *expiry_unix,
        status: 0,
        revealed_preimage: None,
    };
    Change::receipt(
        vec![WalRecord::UpsertHtlc {
            htlc,
            pocket_updates: vec![(*sender, new_sender_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *escrow_id,
        *amount,
        "HTLC conditional escrow locked on-chain",
    )
}

/// `ClaimHtlc`: pays an open HTLC to its recipient against the preimage, before expiry.
pub fn claim(req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::ClaimHtlc {
        escrow_id,
        preimage,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let Some(existing) = state.htlcs.get(escrow_id) else {
        return reject(state, *escrow_id, "HTLC escrow_id not found");
    };
    if existing.status == 1 {
        return unchanged(state, *escrow_id, existing.amount, "HTLC already claimed");
    }
    if ctx.now_unix >= existing.expiry_unix {
        return reject(
            state,
            *escrow_id,
            "HTLC timelock has expired; only refund is allowed",
        );
    }
    if existing.status != 0 || !verify_htlc_preimage(preimage, &existing.hashlock) {
        return reject(
            state,
            *escrow_id,
            "HTLC not open or SHA-256 preimage mismatch",
        );
    }
    let Some(rcv_sp) = state.pockets.get(&existing.recipient) else {
        return reject(state, *escrow_id, "recipient Pocket missing");
    };
    let new_rcv_bal = rcv_sp.state.balance.saturating_add(existing.amount);
    let mut updated = existing.clone();
    updated.status = 1;
    updated.revealed_preimage = Some(*preimage);
    Change::receipt(
        vec![WalRecord::UpsertHtlc {
            htlc: updated,
            pocket_updates: vec![(existing.recipient, new_rcv_bal)],
            fee_burned: Amount::ZERO,
        }],
        None,
        *escrow_id,
        existing.amount,
        "HTLC claimed via SHA-256 preimage (atomic swap preimage revealed)",
    )
}

/// `RefundHtlc`: returns an open HTLC to its sender once it has expired.
pub fn refund(req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::RefundHtlc { escrow_id } = req else {
        unreachable!("dispatched by request type")
    };
    let Some(existing) = state.htlcs.get(escrow_id) else {
        return reject(state, *escrow_id, "HTLC escrow_id not found");
    };
    if existing.status == 2 {
        return unchanged(state, *escrow_id, existing.amount, "HTLC already refunded");
    }
    if existing.status != 0 || ctx.now_unix < existing.expiry_unix {
        return reject(
            state,
            *escrow_id,
            "HTLC not open or timelock has not expired yet",
        );
    }
    let Some(snd_sp) = state.pockets.get(&existing.sender) else {
        return reject(state, *escrow_id, "sender Pocket missing");
    };
    let new_snd_bal = snd_sp.state.balance.saturating_add(existing.amount);
    let mut updated = existing.clone();
    updated.status = 2;
    Change::receipt(
        vec![WalRecord::UpsertHtlc {
            htlc: updated,
            pocket_updates: vec![(existing.sender, new_snd_bal)],
            fee_burned: Amount::ZERO,
        }],
        None,
        *escrow_id,
        existing.amount,
        "expired HTLC refunded 100% to sender Pocket",
    )
}

/// `GetHtlcs` (the 32 newest by id) and `GetHtlcById`.
pub fn list(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let row = |h: &StoredHtlc| {
        (
            h.escrow_id,
            h.sender,
            h.recipient,
            h.amount,
            h.hashlock,
            h.expiry_unix,
            h.status,
            h.revealed_preimage,
        )
    };
    let escrows = match req {
        NodeRpcRequest::GetHtlcById { escrow_id } => {
            state.htlcs.get(escrow_id).map(row).into_iter().collect()
        }
        _ => state.htlcs.values().rev().take(32).map(row).collect(),
    };
    Outcome::Answer(NodeRpcResponse::HtlcList { escrows })
}
