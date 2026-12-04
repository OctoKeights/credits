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

//! Wallet-side logic for payment receipts, travel-rule details, private refunds and proof of
//! reserves, shared by Credits Desktop, Credits Mobile, `xcr-cli` and `xcr-gateway`.
//!
//! The apps keep a [`MerchantView`] in their UI snapshot, call [`run`] with a
//! [`MerchantAction`] on their command thread (it talks to a node), store the updated view back
//! and show the returned message. Money-moving actions reach [`run`] only after the app's
//! review sheet.
//!
//! - **Receipts.** [`pay_with_receipt`] pays a shop or exchange and hands it a sealed receipt
//!   (`xcrreceipt1_…`): posted to the `receipt=` address in its payment link, or shown for the
//!   customer to copy. A receipt can carry IVMS101 travel-rule details and a one-time return
//!   address for refunds. None of it goes on chain.
//! - **Refunds.** A shop keeps receipts in an encrypted [`ReceiptBook`]; [`refund_receipt`]
//!   pays the return address. The customer's wallet finds the refund with its ordinary scan.
//! - **Reserves.** [`build_reserves`] makes a report for an exchange; [`check_reserves`] is the
//!   check anyone (and each customer, with their entry) runs.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::node_rpc::rpc_call;
use xcr_crypto::{
    Scalar, StealthMetaAddress, StealthOutput, derive_stealth_output_with_memo_key, domain_hash,
    seal_stealth_memo,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::checkout::{http_request, http_request_limited, json_bool_field, json_string_field};
use xcr_sdk::payment_receipts::{
    PaymentEvidence, PaymentReceipt, ReturnAddress, TravelRuleData, TravelRuleParty,
    asks_travel_rule, link_vasp_name, open_for_wallet, party_from_bytes, party_to_bytes,
    receipt_key, receipt_url, seal_for_wallet,
};
use xcr_sdk::reserves::{
    RESERVES_REPORT_PREFIX, ReservesEntry, ReservesReport, check_entry, commit_liabilities,
    parse_liabilities_csv, verify_reserves,
};
use xcr_sdk::{PaymentRequestUri, Recipient, hex_decode, parse_recipient};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS, Transaction, TransactionKind};
use xcr_zk::BulletproofRange64;

use crate::{cli_free_transfer_with_seed, cli_resolve_pocket_address, lookup_onchain_handle};

const RPC_TIMEOUT: Duration = Duration::from_secs(8);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest reserves report the apps fetch over HTTP.
pub const MAX_RESERVES_FETCH_BYTES: usize = 64 * 1024 * 1024;

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

mod actions;
mod files;
mod paying;
mod reserves;
mod shop;

pub use actions::*;
pub use files::*;
pub use paying::*;
pub use reserves::*;
pub use shop::*;

#[cfg(test)]
mod tests;
