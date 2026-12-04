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

//! Wallet-side logic for limited keys, covered fees, pre-signed transfers, pay buttons and
//! local-currency invoices, shared by Credits Desktop and Credits Mobile.
//!
//! The apps keep a [`PaymentsView`] in their UI snapshot. To act, an app clones the view, calls
//! [`run`] with a [`PaymentsAction`] on its command thread (never the UI thread: most actions
//! talk to a node), stores the updated view back and shows the returned message. Anything that
//! moves money has already been through the app's review sheet before it reaches [`run`].

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::node_rpc::rpc_call;
use xcr_net::{MAX_LIMITED_KEY_QUERY, NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::checkout::{
    FeeCoverRequest, LocalCurrencyInvoice, PayButton, fee_cover_url, json_bool_field,
    json_string_field,
};
use xcr_sdk::presigned_and_restricted_keys::SignedPresignedTransfer;
use xcr_sdk::{
    LimitedKeyGrant, PresignedTransfer, hex_decode, hex_encode, sign_limited_key_revoke,
    url_decode, url_encode,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::cli_resolve_pocket_address;

const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// How long a limited key may stay valid: one hour up to a year.
pub const LIMITED_KEY_MIN_SECS: u64 = 3_600;
pub const LIMITED_KEY_MAX_SECS: u64 = 366 * 86_400;

mod actions;
mod covered_fees;
mod limited_keys;
mod local_currency;
mod pay_buttons;
mod presigned;

pub use actions::*;
pub use covered_fees::*;
pub use limited_keys::*;
pub use local_currency::*;
pub use pay_buttons::*;
pub use presigned::*;

#[cfg(test)]
mod tests;
