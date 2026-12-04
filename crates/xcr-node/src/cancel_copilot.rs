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

//! **A registered co-pilot for cancellable sends**, on the node
//! (`xcr_sdk::cancel_copilot` has the rules; `xcr_storage::cancel_copilots` the record).
//!
//! An owner may register one other key as their co-pilot. That key can cancel the owner's
//! cancellable sends while their window is open, and do nothing else. The node:
//!
//! 1. **Registers** ([`NodeRpcRequest::RegisterCopilot`]) a co-pilot, a replacement or a
//!    removal with the owner's signature, and takes the ordinary fee from the owner. Adding a
//!    co-pilot where there is none takes effect at the seal that runs the registration.
//!    Removing or replacing the one in force waits for the network's longest cancel window
//!    (`check_copilot_registration` decides), so someone who talks the owner into dropping
//!    their co-pilot cannot have them pay unprotected straight away.
//! 2. **Fixes the co-pilot on each send** when the send is created
//!    (`crate::cancellable_sends`): the key in force at that seal's time is stored on the send
//!    and never changes.
//! 3. **Cancels** ([`NodeRpcRequest::CopilotCancelSend`]) a send with the signature of the key
//!    stored on it, before the send's deadline. The money goes back to the sender through the
//!    same code as the sender's own cancel (`refund_to_sender`). The request names no place
//!    for the money to go, so a co-pilot can stop a payment and can never direct one.
//!
//! Both requests are contract operations: they run at the time of the seal that lists them
//! (`docs/CONSENSUS_PONC.md` §4.2.1), and that time is the only clock these handlers use.
//!
//! **Replays.** A registration's signed id is recorded as spent, so the same request never
//! runs twice, even after the owner has changed their co-pilot again. A cancel ends the send;
//! a send that has ended never changes, and once it is pruned the cancel finds no send at all.
//! The id the co-pilot signed and the send's own cancel id are both recorded as spent, and
//! the send's own id stays spent after pruning, so the send cannot be made again either.
//!
//! **How a wallet sees it.** A send a co-pilot cancelled is recorded under the same cancel id
//! as one its sender cancelled, so the sender's wallet shows it as cancelled without knowing
//! who the co-pilot was.

use std::io;
use xcr_types::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_contracts::cancel_copilot::{
    CopilotCancelSend, CopilotChange, SendState, check_copilot_cancel, check_copilot_registration,
    copilot_cancel_digest, copilot_register_digest, effective_copilot,
};
use xcr_contracts::held_payments_and_drops::verify_gift_or_burn_sig;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::{
    CANCELLABLE_CANCELLED, CANCELLABLE_SETTLED, PersistentLedger, StoredCopilot, WalRecord,
};
use xcr_types::{Address, Amount};

use crate::cancellable_sends::{receipt, refund_to_sender, reject};

/// Runs a [`NodeRpcRequest::RegisterCopilot`] at `now_unix`, the time of the seal that lists it.
pub(crate) fn register(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::RegisterCopilot {
        tx_id,
        owner,
        owner_pubkey,
        copilot,
        effective_from_unix,
        fee,
        salt,
        sig,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let id = *tx_id;
    if ledger.spent_nullifiers.contains(&id) {
        return Ok((
            receipt(
                ledger,
                id,
                Amount::ZERO,
                "co-pilot change already recorded".to_owned(),
            ),
            false,
        ));
    }
    let change = match copilot {
        Some(key) => CopilotChange::Set(*key),
        None => CopilotChange::Remove,
    };
    let expected = copilot_register_digest(chain, owner, &change, *effective_from_unix, *fee, salt);
    if expected != id || !verify_gift_or_burn_sig(owner_pubkey, owner, &id, sig) {
        return reject(ledger, id, "invalid co-pilot registration signature");
    }
    if *fee < Amount::from_bits(rules.min_base_fee_bits) {
        return reject(ledger, id, "fee below the network minimum");
    }
    let Some(balance) = ledger.pockets.get(owner).map(|p| p.state.balance) else {
        return reject(ledger, id, "owner Pocket not found");
    };
    let Some(new_balance) = balance.checked_sub(*fee) else {
        return reject(ledger, id, "insufficient balance for the fee");
    };
    let record = match check_copilot_registration(
        owner,
        ledger.copilot_record(owner).as_ref(),
        &change,
        *effective_from_unix,
        now_unix,
        rules.cancel_window.max_secs,
    ) {
        Ok(record) => record,
        Err(e) => return reject(ledger, id, &e.to_string()),
    };
    let message = match (&record.pending, &change) {
        (None, CopilotChange::Set(_)) => "your co-pilot is set and in force now".to_owned(),
        (None, CopilotChange::Remove) => "you have no co-pilot now".to_owned(),
        (Some(_), _) => format!(
            "recorded: the change takes effect in {} s; until then your co-pilot stays as it is",
            record.pending_effective_unix.saturating_sub(now_unix)
        ),
    };
    let split = crate::charge_split(rules.supply_floor_bps, *fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &split);
    // This one record takes the fee from the owner and stores the new co-pilot record.
    ledger.append_nosync(WalRecord::UpsertCopilot {
        tx_id: id,
        copilot: StoredCopilot::from_record(*owner, &record),
        pocket_updates: vec![(*owner, new_balance)],
        fee_burned: split.burned,
    })?;
    ledger.flush_wal()?;
    Ok((receipt(ledger, id, Amount::ZERO, message), true))
}

/// Runs a [`NodeRpcRequest::CopilotCancelSend`] at `now_unix`, the time of the seal that lists
/// it. The only thing it can do is end the send as cancelled and pay it back to its sender.
pub(crate) fn cancel(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::CopilotCancelSend {
        send_id,
        sender,
        copilot_pubkey,
        sig,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let cancel_id = copilot_cancel_digest(chain, send_id, sender, &copilot_pubkey.to_address());
    if ledger.spent_nullifiers.contains(&cancel_id) {
        return Ok((
            receipt(
                ledger,
                *send_id,
                Amount::ZERO,
                "already cancelled".to_owned(),
            ),
            false,
        ));
    }
    let Some(send) = ledger.cancellable_sends.get(send_id).cloned() else {
        return reject(ledger, *send_id, "no such cancellable send");
    };
    if send.sender != *sender {
        return reject(
            ledger,
            *send_id,
            "that payment was not sent by the named sender",
        );
    }
    let state = match send.status {
        CANCELLABLE_SETTLED => SendState::Settled,
        CANCELLABLE_CANCELLED => SendState::Cancelled,
        _ => SendState::Pending,
    };
    // Everything the rule reads comes from the ledger's own record of the send; from the
    // request it takes only the key and the signature.
    let accepted = match check_copilot_cancel(
        chain,
        &CopilotCancelSend {
            send_id: &send.send_id,
            sender: &send.sender,
            cancel_until_unix: send.cancel_until_unix,
            state,
            copilot_at_creation: send.copilot_at_creation.as_ref(),
        },
        copilot_pubkey,
        sig,
        now_unix,
    ) {
        Ok(accepted) => accepted,
        Err(e) => return reject(ledger, *send_id, &e.to_string()),
    };
    debug_assert_eq!(accepted.refund_to, send.sender);
    debug_assert_eq!(accepted.cancel_id, cancel_id);
    let amount = send.amount;
    let sender_short = send.sender.short_hex();
    refund_to_sender(
        chain,
        ledger,
        send,
        Some(accepted.cancel_id),
        format!(
            "cancelled by the co-pilot: {} is back in the sender's Pocket ({sender_short})",
            amount.format_symbolic()
        ),
    )
}

/// The reply to [`NodeRpcRequest::GetCopilot`]: `owner`'s co-pilot record, and the key in force
/// at `now_unix` by this node's clock.
pub fn copilot_status_reply(
    ledger: &PersistentLedger,
    owner: &Address,
    rules: &ProtocolRules,
    now_unix: u64,
) -> NodeRpcResponse {
    let record = ledger.copilot_record(owner);
    let stored = record.map(|r| StoredCopilot::from_record(*owner, &r));
    NodeRpcResponse::CopilotStatus {
        now_unix,
        change_delay_secs: rules.cancel_window.max_secs,
        in_force: effective_copilot(record.as_ref(), now_unix),
        current: stored.and_then(|s| s.current),
        pending: stored.and_then(|s| s.pending),
    }
}

#[cfg(test)]
mod tests;
