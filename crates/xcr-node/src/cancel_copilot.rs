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
//! `xcr_ops::cancel_copilot` runs the registration and the cancel, and answers `GetCopilot`).
//!
//! An owner may register one other key as their co-pilot. That key can cancel the owner's
//! cancellable sends while their window is open, and do nothing else. The node:
//!
//! 1. **Registers** (`RegisterCopilot`, a sealed operation:
//!    `xcr_ops::cancel_copilot::register`) a co-pilot, a replacement or a
//!    removal with the owner's signature, and takes the ordinary fee from the owner. Adding a
//!    co-pilot where there is none takes effect at the seal that runs the registration.
//!    Removing or replacing the one in force waits for the network's longest cancel window
//!    (`check_copilot_registration` decides), so someone who talks the owner into dropping
//!    their co-pilot cannot have them pay unprotected straight away.
//! 2. **Fixes the co-pilot on each send** when the send is created
//!    (`crate::cancellable_sends`): the key in force at that seal's time is stored on the send
//!    and never changes.
//! 3. **Cancels** (`CopilotCancelSend`, a sealed operation: `xcr_ops::cancel_copilot::cancel`)
//!    a send with the signature of the key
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

#[cfg(test)]
use xcr_consensus::ProtocolRules;
#[cfg(test)]
use xcr_contracts::cancel_copilot::{
    CopilotChange, copilot_cancel_digest, copilot_register_digest, effective_copilot,
};
#[cfg(test)]
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
#[cfg(test)]
use xcr_storage::{CANCELLABLE_CANCELLED, PersistentLedger, WalRecord};
#[cfg(test)]
use xcr_types::{Address, Amount};

pub use xcr_ops::cancel_copilot::copilot_status_reply;

#[cfg(test)]
mod tests;
