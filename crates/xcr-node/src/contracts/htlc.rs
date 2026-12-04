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

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_lock_htlc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        now_unix, min_fee, ..
    } = *ctx;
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
    {
        if ledger.htlcs.contains_key(escrow_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *escrow_id,
                    amount: *amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "HTLC already locked (idempotent)".to_owned(),
                },
                false,
            ));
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
        if sender_pubkey.to_address() != *sender || expected_id != *escrow_id || !sig_ok {
            return Ok((
                reject(ledger, *escrow_id, "invalid HTLC lock signature or digest"),
                false,
            ));
        }
        if amount.is_zero() || *fee < min_fee || *expiry_unix <= now_unix {
            return Ok((
                reject(
                    ledger,
                    *escrow_id,
                    "invalid HTLC amount, fee, or past expiry",
                ),
                false,
            ));
        }
        if !ledger.pockets.contains_key(recipient) {
            return Ok((
                reject(
                    ledger,
                    *escrow_id,
                    "recipient Pocket must be registered first",
                ),
                false,
            ));
        }
        let Some(total_debit) = amount.checked_add(*fee) else {
            return Ok((reject(ledger, *escrow_id, "HTLC amount overflow"), false));
        };
        let Some(sender_sp) = ledger.pockets.get(sender) else {
            return Ok((reject(ledger, *escrow_id, "sender Pocket not found"), false));
        };
        let Some(new_sender_bal) = sender_sp.state.balance.checked_sub(total_debit) else {
            return Ok((
                reject(ledger, *escrow_id, "insufficient Pocket balance for HTLC"),
                false,
            ));
        };
        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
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
        ledger.append_nosync(WalRecord::UpsertHtlc {
            htlc,
            pocket_updates: vec![(*sender, new_sender_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *escrow_id,
                amount: *amount,
                new_state_root: ledger.state_merkle_root(),
                message: "HTLC conditional escrow locked on-chain".to_owned(),
            },
            true,
        ))
    }
}

pub(super) fn handle_claim_htlc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::ClaimHtlc {
        escrow_id,
        preimage,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(existing) = ledger.htlcs.get(escrow_id).cloned() else {
            return Ok((
                reject(ledger, *escrow_id, "HTLC escrow_id not found"),
                false,
            ));
        };
        if existing.status == 1 {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *escrow_id,
                    amount: existing.amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "HTLC already claimed".to_owned(),
                },
                false,
            ));
        }
        if now_unix >= existing.expiry_unix {
            return Ok((
                reject(
                    ledger,
                    *escrow_id,
                    "HTLC timelock has expired; only refund is allowed",
                ),
                false,
            ));
        }
        if existing.status != 0 || !verify_htlc_preimage(preimage, &existing.hashlock) {
            return Ok((
                reject(
                    ledger,
                    *escrow_id,
                    "HTLC not open or SHA-256 preimage mismatch",
                ),
                false,
            ));
        }
        let Some(rcv_sp) = ledger.pockets.get(&existing.recipient) else {
            return Ok((
                reject(ledger, *escrow_id, "recipient Pocket missing"),
                false,
            ));
        };
        let new_rcv_bal = rcv_sp.state.balance.saturating_add(existing.amount);
        let mut updated = existing.clone();
        updated.status = 1;
        updated.revealed_preimage = Some(*preimage);
        ledger.append_nosync(WalRecord::UpsertHtlc {
            htlc: updated,
            pocket_updates: vec![(existing.recipient, new_rcv_bal)],
            fee_burned: Amount::ZERO,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *escrow_id,
                amount: existing.amount,
                new_state_root: ledger.state_merkle_root(),
                message: "HTLC claimed via SHA-256 preimage (atomic swap preimage revealed)"
                    .to_owned(),
            },
            true,
        ))
    }
}

pub(super) fn handle_refund_htlc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::RefundHtlc { escrow_id } = req else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(existing) = ledger.htlcs.get(escrow_id).cloned() else {
            return Ok((
                reject(ledger, *escrow_id, "HTLC escrow_id not found"),
                false,
            ));
        };
        if existing.status == 2 {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *escrow_id,
                    amount: existing.amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "HTLC already refunded".to_owned(),
                },
                false,
            ));
        }
        if existing.status != 0 || now_unix < existing.expiry_unix {
            return Ok((
                reject(
                    ledger,
                    *escrow_id,
                    "HTLC not open or timelock has not expired yet",
                ),
                false,
            ));
        }
        let Some(snd_sp) = ledger.pockets.get(&existing.sender) else {
            return Ok((reject(ledger, *escrow_id, "sender Pocket missing"), false));
        };
        let new_snd_bal = snd_sp.state.balance.saturating_add(existing.amount);
        let mut updated = existing.clone();
        updated.status = 2;
        ledger.append_nosync(WalRecord::UpsertHtlc {
            htlc: updated,
            pocket_updates: vec![(existing.sender, new_snd_bal)],
            fee_burned: Amount::ZERO,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *escrow_id,
                amount: existing.amount,
                new_state_root: ledger.state_merkle_root(),
                message: "expired HTLC refunded 100% to sender Pocket".to_owned(),
            },
            true,
        ))
    }
}
