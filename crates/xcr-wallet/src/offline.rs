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

//! Wallet-side logic for **paying with no internet** and **sending with poor internet**, shared
//! by Credits Desktop and Credits Mobile (`docs/OFFLINE.md`).
//!
//! - **Offline allowances.** While online, set money aside ([`OfflineAction::SetAside`]). With
//!   no network at all, sign a payment against it ([`OfflineAction::MakePayment`]) and show it to
//!   the other phone as a sequence of QR codes. The receiver checks everything it can offline
//!   ([`OfflineAction::ReadIncoming`]), accepts it, and hands it in the next time either phone is
//!   online ([`OfflineAction::Refresh`]).
//! - **Relayed payments.** A wallet with little or no connection signs a complete payment
//!   ([`OfflineAction::SignForRelay`]) and hands the code (`xcrrelay1_…`) to anyone who can
//!   reach the network: a nearby Credits app ([`OfflineAction::PassOn`]), or a Credits gateway by
//!   text message or any other store-and-forward channel (`POST /api/relay`). It is signed in
//!   full, so nobody passing it on can change it.
//! - **The outbox** holds this wallet's own relayed payments and codes other people gave this
//!   phone to pass on. A code that can't reach the network yet is kept, and
//!   [`OfflineAction::Refresh`] sends each waiting one once, never one the network already has,
//!   with longer waits between tries ([`RELAY_RETRY_WAITS_SECS`]) until it stops after
//!   [`MAX_RELAY_TRIES`] ([`RelayStatus::GaveUp`]). [`OfflineAction::SendNow`] sends one at once
//!   and [`OfflineAction::RemoveRelayed`] takes one off the list.
//!
//! The apps keep an [`OfflineView`] in their UI snapshot. To act, an app clones the view, calls
//! [`run`] on its command thread, stores the view back and shows the returned message
//! ([`OfflineAction::Load`] only reads the record into the view). Anything that moves money has
//! been through the app's review sheet first.
//!
//! What this wallet did offline is kept in an encrypted file ([`offline_book_path`]), written
//! atomically. A payment is only shown after its slice of the allowance is saved, so a crash or
//! a full disk can never make the wallet sign the same money twice.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::node_rpc::rpc_call;
use xcr_consensus::{NetworkProfile, ProtocolRules, RuleSchedule};
use xcr_crypto::PublicKey;
use xcr_net::{MAX_OFFLINE_ALLOWANCE_QUERY, NodeRpcRequest, NodeRpcResponse, OfflineAllowanceWire};
use xcr_sdk::history::EncryptedActivityLog;
use xcr_sdk::offline_allowance::{
    MAX_OFFLINE_PAY_WINDOW_SECS, MIN_OFFLINE_PAY_WINDOW_SECS, OFFLINE_CLOCK_SLACK_SECS,
    OFFLINE_PAYMENT_PREFIX, OfflineAllowanceTerms, OfflinePayment, OfflineRefusal,
    check_offline_payment, sign_allowance_open, sign_offline_payment,
};
use xcr_sdk::text_parts::{
    QR_PART_CHARS, SMS_PART_CHARS, b64url_decode, b64url_encode, split_into_parts,
};
use xcr_sdk::{
    PaymentRequestUri, hex_decode_array, hex_encode, parallel_lane_pay_digest,
    sign_parallel_lane_pay, verify_bundle_or_lane_sig,
};
use xcr_types::{Address, Amount, EpochId, Hash32};

/// Prefix of a relayed payment's code.
pub const RELAY_PREFIX: &str = "xcrrelay1_";

/// Highest payment lane a relayed payment may use.
const MAX_LANE_ID: u32 = 10_000;

/// How long the wallet waits for the network while it might be offline.
const QUICK_TIMEOUT: Duration = Duration::from_secs(3);
const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// Allowance lengths the apps offer, in days.
pub const ALLOWANCE_DAY_CHOICES: [u64; 4] = [1, 3, 7, 30];

/// The receiver's default offline limit per payment, when they haven't chosen one.
pub const DEFAULT_ACCEPT_LIMIT_CREDITS: u64 = 25;

/// What a receiver shows the payer, said the same way in both apps.
pub const OFFLINE_RECEIVE_HINT: &str = "Show the payer your offline code: your full public \
     address. Offline payments can't go to a private address or an @handle, because those need \
     the network to look up.";

mod actions;
mod book;
mod network;
mod payments;
mod relay;
mod view;

pub use actions::*;
pub use book::*;
pub use network::*;
pub use payments::*;
pub use relay::*;
pub use view::*;

#[cfg(test)]
mod tests;
