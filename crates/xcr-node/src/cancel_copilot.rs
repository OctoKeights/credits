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
//! (`xcr_sdk::cancel_copilot` has the rules; `xcr_storage::cancel_copilots` the record;
//! `xcr_ops::cancel_copilot` runs the registration and answers `GetCopilot`).
//!
//! An owner may register one other key as their co-pilot. That key can cancel the owner's
//! cancellable sends while their window is open, and do nothing else. The node:
//!
//! 1. **Registers** ([`NodeRpcRequest::RegisterCopilot`], a sealed operation:
//!    `xcr_ops::cancel_copilot::register`) a co-pilot, a replacement or a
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
    CopilotCancelSend, SendState, check_copilot_cancel, copilot_cancel_digest,
};
#[cfg(test)]
use xcr_contracts::cancel_copilot::{CopilotChange, copilot_register_digest, effective_copilot};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
#[cfg(test)]
use xcr_storage::WalRecord;
use xcr_storage::{CANCELLABLE_CANCELLED, CANCELLABLE_SETTLED, PersistentLedger};
#[cfg(test)]
use xcr_types::Address;
use xcr_types::Amount;

use crate::cancellable_sends::{receipt, refund_to_sender, reject};

pub use xcr_ops::cancel_copilot::copilot_status_reply;

/// Runs a [`NodeRpcRequest::RegisterCopilot`] at `now_unix`, the time of the seal that lists it,
/// through the sealed operation (`xcr_ops::cancel_copilot::register`), for the cancellable
/// send dispatch (the contract dispatch runs that operation itself).
pub(crate) fn register(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let outcome =
        xcr_ops::cancel_copilot::register(chain, req, ledger, &xcr_ops::Ctx::new(rules, now_unix));
    crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome)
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

#[cfg(test)]
mod tests;
