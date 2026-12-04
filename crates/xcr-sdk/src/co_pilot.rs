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

//! **The new-recipient shield and the co-pilot**: scam protection that never gives up custody.
//!
//! Most theft from ordinary people is a phone call: someone talks the owner into paying a
//! stranger, now. Two things blunt it, and neither takes the owner's keys away.
//!
//! 1. **The new-recipient shield** ([`ShieldPolicy`], [`decide`]). The owner turns it on once.
//!    From then on a payment at or above a chosen amount to someone the wallet doesn't know yet
//!    leaves as a *cancellable send* ([`crate::cancellable_sends`]) with a chosen window
//!    (4 hours unless changed) instead of an instant payment. So does any payment, of any size,
//!    to a look-alike of someone the wallet knows ([`crate::address_check`]). People the wallet
//!    knows and small amounts stay instant.
//!
//!    *Knowing* someone takes time: a recipient counts as known once the wallet first paid
//!    them, or the owner added them as trusted, at least one window ago. Paying a stranger one
//!    coin and then everything, or adding them as a contact while still on the call, changes
//!    nothing until the window has passed.
//!
//!    Turning the shield off or loosening it (a higher amount, a shorter window) only takes
//!    effect one window after it was asked for ([`CoPilotBook::request_policy`]); tightening is
//!    immediate. A caller can't talk the owner into switching it off and paying at once.
//!
//! 2. **The co-pilot** ([`CoPilot`]). The owner names one trusted person. Each shielded send is
//!    told to that person's wallet in an encrypted note ([`ShieldedSendNote`]) that says who is
//!    being paid, how much, until when it can be undone, and the send's id. The co-pilot can
//!    ask the owner's wallet to undo it ([`CoPilotMemo::UndoRequest`]); the owner's wallet shows
//!    the request and undoes the send with one confirmation. Changing or removing the co-pilot
//!    waits one window too.
//!
//! **What the network allows.** A cancellable send can be cancelled by the sender's own key
//! and by the co-pilot key the sender had registered on chain when the send was made
//! ([`crate::cancel_copilot`]; `xcr_wallet::copilot_chain` registers one and cancels with
//! it). That is separate from this module: the co-pilot named here is told and can ask, and
//! needs no registration. Without a registered co-pilot, the one cancel-only power is a cancel
//! the owner signed in advance: what the owner signs to cancel a send never changes, and anyone may hand that
//! signature to a node. [`UndoCode`] (`xcrundo1_…`) is that signature for one send. Whoever
//! holds it can undo that one send while its window is open, sending the money back to the
//! owner, and can do nothing else. It is too large for an encrypted note, so the owner's wallet
//! hands it over some other way.
//!
//! The co-pilot never gets a key, a limit or a signature that moves money anywhere but back
//! to its owner.
//!
//! This module is the pure part: decisions, the notes' wire form, and the sealed book a wallet
//! keeps. Reading files aside, it touches nothing outside its arguments; sending, scanning and
//! cancelling live in `xcr_wallet::co_pilot`.

use std::fs;
use std::io;
use std::path::Path;

use xcr_consensus::{CancelWindowRules, NetworkProfile};
use xcr_crypto::{PublicKey, SignatureScheme, ct_eq_slice, domain_hash, os_random_fill};
use xcr_types::{Address, Amount, Hash32};

use crate::address_check::{KnownRecipient, RecipientCheck, canonical_address, check_recipient};
use crate::cancellable_sends::{
    DEFAULT_NEW_RECIPIENT_THRESHOLD_BITS, cancellable_send_cancel_id, sign_cancellable_send_cancel,
};
use crate::hex::{hex_decode, hex_decode_array, hex_encode};
use crate::text_parts::{b64url_decode, b64url_encode};

/// The cancel window a shielded send gets unless the owner chooses another: 4 hours.
pub const DEFAULT_SHIELD_WINDOW_SECS: u64 = 4 * 3_600;

/// The amount at or above which a payment to a new recipient is shielded unless the owner
/// chooses another: 100 XCR.
pub const DEFAULT_SHIELD_THRESHOLD_BITS: u64 = DEFAULT_NEW_RECIPIENT_THRESHOLD_BITS;

/// Most recipients the book remembers paying; the oldest go first.
pub const MAX_BOOK_PAID: usize = 2_000;
/// Most trusted recipients.
pub const MAX_BOOK_TRUSTED: usize = 500;
/// Most shielded sends, notes and requests the book keeps; the oldest go first.
pub const MAX_BOOK_RECORDS: usize = 500;
/// Longest name of a co-pilot, a trusted recipient or a person watched over, in bytes.
pub const MAX_CO_PILOT_NAME_BYTES: usize = 48;

/// Bytes of the token that proves an undo request comes from whoever read the note.
pub const UNDO_TOKEN_BYTES: usize = 10;

mod book;
mod book_file;
mod notes;
mod shield;
mod undo_code;

// In reading order, one group each: the developer site lists the module's items in this order,
// and rustfmt sorts `use` lines that touch.
pub use shield::*;

pub use notes::*;

pub use book::*;

pub use undo_code::*;

#[cfg(test)]
mod tests;
