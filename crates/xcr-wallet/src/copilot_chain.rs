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

//! **The co-pilot on chain**: a key the network itself lets cancel your cancellable sends.
//!
//! [`crate::co_pilot`] is the wallet-to-wallet half: the co-pilot is *told* about each
//! shielded send and can *ask* the owner to undo it, or use an undo code the owner handed
//! over for one send. That works only if the owner's wallet is reachable and the owner agrees.
//!
//! This module is the half the network enforces. The owner registers the co-pilot's public
//! key once ([`register_copilot`]). From then on every cancellable send the owner makes
//! carries that key, and the co-pilot's wallet can cancel such a send by itself while its
//! window is open ([`copilot_cancel`]), even if the owner is on the phone with a scammer and
//! will not listen. A cancelled send goes back to the owner's own Pocket and nowhere else:
//! the co-pilot can stop a payment and can never direct one.
//!
//! Adding a co-pilot is in force at once. Replacing or removing one waits for the network's
//! longest cancel window, and a send keeps the co-pilot it was made with, so nobody can talk
//! the owner into dropping their co-pilot and paying unprotected straight away.

use std::net::SocketAddr;
use std::path::Path;

use xcr_crypto::PublicKey;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::cancel_copilot::{
    CopilotChange, copilot_key_code, parse_copilot_key_code, sign_copilot_cancel,
    sign_copilot_register,
};
use xcr_types::{Address, Hash32};

use crate::cancellable::{fee, receipt_message};
use crate::co_pilot::load_book;
use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};

/// The code this wallet gives to someone who wants it as their co-pilot (`xcrcopilot1_…`).
/// It is a public key: it lets nobody spend or sign anything.
pub fn my_copilot_key_code(seed: &[u8; 32]) -> String {
    copilot_key_code(&xcr_sdk::pocket_keypair(seed).public_key())
}

fn fresh_salt() -> [u8; 16] {
    let entropy = xcr_crypto::os_random_32();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&entropy[..16]);
    salt
}

fn send_registration(
    seed: &[u8; 32],
    change: CopilotChange,
    node_addr: SocketAddr,
) -> Result<String, String> {
    let s = sign_copilot_register(&crate::cli_chain(), seed, change, 0, fee(), fresh_salt())
        .map_err(|e| {
            let mut why = e.to_string();
            if let Some(first) = why.get_mut(..1) {
                first.make_ascii_uppercase();
            }
            format!("{why}.")
        })?;
    receipt_message(rpc_call(
        node_addr,
        &NodeRpcRequest::RegisterCopilot {
            tx_id: s.tx_id,
            owner: s.owner,
            owner_pubkey: s.owner_pubkey,
            copilot: s.change.target(),
            effective_from_unix: s.effective_from_unix,
            fee: s.fee,
            salt: s.salt,
            sig: s.sig,
        },
        DEFAULT_RPC_TIMEOUT,
    ))
}

/// Owner side: registers the key in `key_code` (`xcrcopilot1_…`, from the co-pilot's wallet)
/// as this wallet's co-pilot on the network. Costs the ordinary fee.
pub fn register_copilot(
    seed: &[u8; 32],
    key_code: &str,
    node_addr: SocketAddr,
) -> Result<String, String> {
    let key = parse_copilot_key_code(key_code).ok_or_else(|| {
        String::from(
            "That isn't a co-pilot code (xcrcopilot1_…). Your co-pilot gets theirs with xcr-cli copilot-key.",
        )
    })?;
    send_registration(seed, CopilotChange::Set(key), node_addr)
}

/// Owner side: asks the network to remove this wallet's co-pilot. Takes effect only after the
/// network's longest cancel window; sends made before then keep the co-pilot.
pub fn unregister_copilot(seed: &[u8; 32], node_addr: SocketAddr) -> Result<String, String> {
    send_registration(seed, CopilotChange::Remove, node_addr)
}

/// An owner's co-pilot as the network holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainCopilot {
    /// The node's clock when it answered.
    pub now_unix: u64,
    /// How long replacing or removing a co-pilot waits.
    pub change_delay_secs: u64,
    /// The co-pilot a send made now would carry.
    pub in_force: Option<PublicKey>,
    /// A change in waiting: the co-pilot there will be (`None` for none) and from when.
    pub pending: Option<(Option<PublicKey>, u64)>,
}

impl ChainCopilot {
    /// A few lines for the owner.
    pub fn describe(&self) -> String {
        let name = |key: &Option<PublicKey>| {
            key.as_ref()
                .map_or("no co-pilot".to_owned(), copilot_key_code)
        };
        let mut out = match &self.in_force {
            Some(key) => format!(
                "Registered co-pilot: {}. They can cancel a cancellable send you make from now on while its window is open; the money comes back to you.",
                copilot_key_code(key)
            ),
            None => "Registered co-pilot: none.".to_owned(),
        };
        if let Some((next, at)) = &self.pending
            && *at > self.now_unix
        {
            out.push_str(&format!(
                "\nChange waiting, in force in {}: {}.",
                crate::cancellable::time_left_label(at - self.now_unix),
                name(next)
            ));
        }
        out
    }
}

/// The co-pilot the network holds for `owner`.
pub fn copilot_status(owner: &Address, node_addr: SocketAddr) -> Result<ChainCopilot, String> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetCopilot { owner: *owner },
        DEFAULT_RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::CopilotStatus {
            now_unix,
            change_delay_secs,
            in_force,
            pending,
            ..
        }) => Ok(ChainCopilot {
            now_unix,
            change_delay_secs,
            in_force,
            pending,
        }),
        Ok(NodeRpcResponse::Error(why)) => Err(why),
        Ok(other) => Err(format!("unexpected reply: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

/// Co-pilot side: cancels `sender`'s send `send_id` on the network with this wallet's key.
/// Works only if this wallet was the sender's registered co-pilot when the send was made, and
/// only while the send's window is open. The money goes back to the sender.
pub fn copilot_cancel(
    seed: &[u8; 32],
    send_id: &Hash32,
    sender: &Address,
    node_addr: SocketAddr,
) -> Result<String, String> {
    let (copilot_pubkey, _, sig) = sign_copilot_cancel(&crate::cli_chain(), seed, send_id, sender);
    receipt_message(rpc_call(
        node_addr,
        &NodeRpcRequest::CopilotCancelSend {
            send_id: *send_id,
            sender: *sender,
            copilot_pubkey,
            sig,
        },
        DEFAULT_RPC_TIMEOUT,
    ))
}

/// Co-pilot side: the sender of `send_id`, from the note this wallet received about it
/// ([`crate::co_pilot::sync`]), if a node confirmed that someone this wallet watches over
/// made the send.
pub fn watched_sender(book_path: &Path, seed: &[u8; 32], send_id: &Hash32) -> Option<Address> {
    let book = load_book(book_path, seed).ok()?;
    book.notes
        .iter()
        .find(|n| n.send_id == *send_id)
        .and_then(|n| n.ward)
}
